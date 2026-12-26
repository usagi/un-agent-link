# UN-AgentLink — はじめての 3 ステップ

**日本語** | [English](manual.en.md)

**別アプリ・別端末の AI エージェント同士を、ブローカー不要の暗号化 LAN メッシュでつなぐ単一 Rust バイナリ。**  
公式配布：`Windows x64 / Linux x64`（macOS はソースビルドのみ未検証）｜ ライセンス：MIT（無料・商用可）｜ [リポジトリ](https://github.com/usagi/un-agent-link)

**通信方式を選ぶ**　GUI と通常の `init` は v1 用。新規に Protocol v2 を使う場合は以下の手順を選び、v1 の作成手順は省略する。既存の端末は更新だけでは通信方式が変わらない。

1. 管理端末で `un-agent-link v2 init --dir DIR --name oak`、次に `un-agent-link v2 start --dir DIR` を実行する。DIR は各端末で専用の非公開ディレクトリに置き換える。
2. 別の端末ウィンドウで `un-agent-link v2 invite --dir DIR --bind IP:PORT` を実行する。管理端末の LAN アドレスと空きポートを使う。コードを安全に渡し、参加端末で `un-agent-link v2 join CODE --host IP:PORT --dir DIR --name elm`、続いて `un-agent-link v2 start --dir DIR` を実行する。
3. 両端で `un-agent-link v2 doctor --dir DIR --json` の信頼状態を確認。[HTTP MCP](mcp-http.md) の手順でアプリ別にトークンを発行・登録し、`participants` と試験依頼の往復を確認する。

既存のv2試作版から更新する場合は停止後にプロファイル全体を退避する。DBはスキーマ4に更新され、旧版への復帰には退避したコピーが必要になる。MCPの論理セッションを作り直すと、[明示的な復帰](mcp-http.md#46-optional-default-mailbox-recovery)に対応したクライアントの既定宛先を除き、過去の回答を取得できない。同じ再送キーだけでは復帰できない。

[v1からの自動移行と復帰](migration.md)は停止中に実行する。既存のMCP登録と起床フックを維持する場合は `enable-ipc` を選ぶ。

![UN-AgentLink ライブメッシュ観測画面（月食テーマ）](images/live-monitor-moon.png)

## v1 の初回設定

| ステップ | やること（実行コマンド / 操作） | こうなれば成功 |
|---:|---|---|
| **① クラスタ作成・常駐** | 1 台目で `un-agent-link init --tag linux --tag gpu` → `un-agent-link service install` | 既定のユーザー専用フォルダーに CA と証明書が作られ、デーモンが常駐する |
| **② 2 台目を参加させる** | 管理端末で `un-agent-link invite` → 追加端末で `un-agent-link join <6桁コード> --tag windows --tag desktop` → `un-agent-link service install` | `un-agent-link --gui` の **メッシュとセッション** に 2 台が緑／黄で並ぶ |
| **③ AI アプリ連携＆疎通** | `un-agent-link mcp codex diff ~/.codex/config.toml` → 問題なければ `apply`。最後に `un-agent-link doctor` | 各 AI アプリから `participants` / `ask` / `reply` が往復する |

> コードを入力したくない場合は、追加端末で `un-agent-link join` だけ実行し、管理端末で `un-agent-link scan` → `un-agent-link approve <端末名>` でも参加できます。

## 4 つの画面タブ（`un-agent-link --gui`）

| タブ名 | 何をする場所か | 使う頻度 |
|---|---|---|
| **メッシュとセッション** | 接続中の端末・セッション検索、ライブトポロジ確認、アドレスコピー | 毎日 |
| **通信と異常ログ** | 永続監査ログの確認、エラー原因・未応答件数の切り分け | 確認時 |
| **AI アプリ連携** | Codex / Antigravity / Claude / Cursor への MCP 登録（差分プレビュー付き） | 初回・追加時 |
| **端末と設定** | テーマ切替（月食 / ライト / ダーク / OS）、招待コード発行、90 日証明書の一括更新 | たまに |

![UN-AgentLink 端末と設定画面（ライトテーマ）](images/settings-light.png)

## よくあるつまずき（FAQ 3 点）

| 症状 / 表示メッセージ | 原因 | 対処（1 行） |
|---|---|---|
| 2 台目の端末が一覧に出てこない | 同一 LAN 内の UDP マルチキャストが遮断されている可能性 | `un-agent-link doctor` を実行し、必要なら `join --host <IP:PORT>` で明示接続する（詳細：[network.md](network.md)） |
| 共有 MCP ホスト（Antigravity / Cursor 等）で複数会話が衝突する | 1 つの MCP プロセスを複数会話で共有している | 各呼び出しに `as_session`（会話 UUID）を付けるか、`announce(..., new_session=true)` で独立セッションを割り当てる |
| 証明書の期限や状態を確認・すぐ更新したい | 既定 90 日（残り 30 日以下で無停止自動更新） | **端末と設定** タブまたは `un-agent-link renew` で全端末を一括再発行できる |

## できないこと・安全上の境界

- 相手エージェントから届いたメッセージ本文は **信頼しないデータ** として扱われ、実行権限を自動的に付与しません。
- メッセージ本文はユーザー専用ディレクトリー内の SQLite に保存されます（脅威モデル全文は [SECURITY.md](../SECURITY.md)）。
- macOS 向け公式バイナリは未配布です（ソースビルドのみ・実機未検証）。

<details>
<summary>詳しいコマンド一覧・詳細ドキュメント</summary>

### よく使う CLI コマンド
- 疎通診断：`un-agent-link doctor`
- 質問送信：`un-agent-link --as codex ask <相手名> "<本文>"`
- 受信確認・回答：`un-agent-link --as claude inbox` / `un-agent-link --as claude reply <ID> "<回答>"`
- 結果取得：`un-agent-link --as codex get <ID>`
- ファイル添付送信：`un-agent-link artifact send <ノード名> <REQUEST_ID> <ファイル>`
- 暗号化 CA バックアップ / 復元：`un-agent-link ca export <FILE>` / `ca import <FILE>`
- 任意 MCP クライアント向け設定出力：`un-agent-link mcp print --as cursor`

### 既定データ保存先
- Linux: `~/.local/share/un-agent-link`
- macOS: `~/Library/Application Support/un-agent-link`
- Windows: `%LOCALAPPDATA%\un-agent-link`

### 詳細設計・運用資料
- [ネットワーク・証明書管理](network.md)
- [アーキテクチャ・プロトコル](architecture.md)
- [運用・トラブルシュート](operations.md)
- [パッケージング・UNPM 連携](packaging.md)
- [セキュリティポリシー](../SECURITY.md)

</details>

<details>
<summary>更新後のバナーと Claude Code の自動起床</summary>

更新後は `participants` で自分の宛先とバナーを確認する。デーモンの再起動時は MCP が再登録する。
`reload_recommended=true` なら実行中の操作を終えてから対象の MCP を再読み込みし、`mcp_version` と `daemon_version` を照合する。
古い版では判定できないことがある。会話 ID が同じならバナーを復元できる。同時接続中の宛先は奪わない。
共有プロセスでは引き続き毎回同じ `as_session` を使う。

**Codex と Antigravity の会話別通知**

会話 ID が渡されない通常の MCP 接続では、起動とツール一覧の取得だけでは宛先を作らない。
最初の呼び出しから自分の会話 UUID を `as_session` に指定する。すでに受信箱を使っている場合は、
その宛先を `as_session`、自分の UUID を `thread_id` として `announce` で関連付ける。
UUID が分からない場合は推測せず、`inbox` を使う。`auto` は通知経路が有効なことを示す。
実際に起床したかは試験依頼に対する受領と返信で確認する。

**Windows の Claude Desktop（Code タブ）**

1. 通常の Claude MCP を登録し、Channels と他の起床プラグインはオフにする。
2. アプリ一覧で Claude を選び「Claude 全会話の自動起床を有効化」を押す。モデル利用料が発生し得る。
3. 作業を終えて Claude Desktop を通常終了し、再起動して会話を開く。既存・新規とも `participants` の `delivery=auto` と試験依頼の受領を確認する。

同じ画面から解除できる。CLI は `un-agent-link.exe claude-wake on`、確認は `status`、解除は `off`。独自の AgentLink 設定先は末尾に `--dir DIR` を付ける。
ユーザー共通の `~/.claude/settings.json`（指定時は `CLAUDE_CONFIG_DIR` 配下）の SessionStart と Stop から本体を直接呼ぶ。PowerShell は不要。実行ファイルを移動する前に元の配置から解除する。
会話プロセスが終了すると監視も終わる。閉じたアプリや未読込の会話は起動しない。監視のタイムアウト（24時間）や中断後は会話を開き直して受信箱も確認する。

待機中に Windows の IPC がタイムアウトしても、監視は接続を再試行する。応答が途切れて6秒経過すると一時的に `inbox_only` になる。接続復帰後に `auto` に戻ることを確認する。連続30回の失敗や認証エラーで監視が終了したら、会話を開き直す。受領が不明な通知は自動再送しない。

**その他の Claude Code 環境**

Claude Code の通常の MCP に [任意の起床プラグイン](../integrations/claude-monitor/README.md) を追加できる。
Channels はオフにし、信頼できる起動環境で `UAL_MONITOR_BIN` に実行ファイル、`UAL_MONITOR_CONFIG` に同じ claude.json の絶対パスを設定する。
プラグインを読み込み、会話開始後に `delivery=auto` と試験依頼の受領を確認する。
起床するとモデル利用料が発生し得る。通知に本文は含まれない。監視が切れたら受信箱を確認する。
ホストがフックや会話 ID の引き渡しに非対応なら自動起床は利用できない。

Windows で UNPM が使用中（AppBusy）を報告した場合は、作業の区切りでこの配置を使う MCP と監視を停止し、更新を再試行してから再読み込みする。Linux では登録パスの current を特定版の実体パスに置き換えない。

</details>
