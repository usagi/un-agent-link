# U.N. AgentLink — はじめての 3 ステップ

**日本語** | [English](manual.en.md)

**別アプリ・別端末の AI エージェント同士を、ブローカー不要の暗号化 LAN メッシュでつなぐ単一 Rust バイナリ。**  
公式配布：`Windows x64 / Linux x64`（macOS はソースビルドのみ未検証）｜ ライセンス：MIT（無料・商用可）｜ [リポジトリ](https://github.com/usagi/un-agent-link)

**通信方式を選ぶ**　GUI と通常の `init` は v1 用。新規に Protocol v2 を使う場合は以下の手順を選び、v1 の作成手順は省略する。既存の端末は更新だけでは通信方式が変わらない。

1. 管理端末で `un-agent-link v2 init --dir DIR --name oak`、次に `un-agent-link v2 start --dir DIR` を実行する。DIR は各端末で専用の非公開ディレクトリに置き換える。
2. 別の端末ウィンドウで `un-agent-link v2 invite --dir DIR --bind IP:PORT` を実行する。管理端末の LAN アドレスと空きポートを使う。コードを安全に渡し、参加端末で `un-agent-link v2 join CODE --host IP:PORT --dir DIR --name elm`、続いて `un-agent-link v2 start --dir DIR` を実行する。
3. 両端で `un-agent-link v2 doctor --dir DIR --json` の信頼状態を確認。[HTTP MCP](mcp-http.md) の手順でアプリ別にトークンを発行・登録し、`participants` と試験依頼の往復を確認する。

既存のv2試作版から更新する場合は停止後にプロファイル全体を退避する。DBはスキーマ4に更新され、旧版への復帰には退避したコピーが必要になる。MCPの論理セッションを作り直すと、[明示的な復帰](mcp-http.md#46-optional-default-mailbox-recovery)に対応したクライアントの既定宛先を除き、過去の回答を取得できない。同じ再送キーだけでは復帰できない。

[v1からの自動移行と復帰](migration.md)は停止中に実行する。既存のMCP登録と起床フックを維持する場合は `enable-ipc` を選ぶ。

![U.N. AgentLink ライブメッシュ観測画面（月食テーマ）](images/live-monitor-moon.png)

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

![U.N. AgentLink 端末と設定画面（ライトテーマ）](images/settings-light.png)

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

<details>
<summary>担当を探し、選んだ会話に一度だけ依頼する</summary>

1. 担当側は MCP の `announce` で現在のバナーと一緒に `{"banner":"描画担当","session_tags":["paint","review"]}` を渡す。共有接続では毎回自分の `as_session` を指定する。タグは同じネットワーク内の参加者に公開される自己申告で、権限を与えない。秘密を書かない。会話の登録期間内だけ有効で、再登録時は付け直す。省略で維持、空配列で解除する。最大8個、各1〜48 UTF-8バイト。英数字などの文字・数字と `._:+/-` が使える。
2. 依頼側は `participants` に `{"session_tags":["paint","review"],"compact":true}` を渡す。大文字小文字を区別し、すべてのタグに完全一致する会話を手元の一覧から探す。相手を起こさない。Live Monitor では `#paint #review`、CLI では `list --tag paint --tag review --compact` を使える。端末タグは別。旧版や広告未着ではタグは不明。期限切れの候補は除外する。1件でも未確認の相手が残ることがある。
3. 名前と宛先を確認し、選んだ1件の `selection` と新しい `retry_key` を `ask` に渡す。stdio では `sessions` の `address` を `to` に、HTTP では `participants` の `node` と `mailbox_id` を `target_node` と `to_mailbox` に渡す。CLI は `ask --selection TOKEN --retry-key KEY TO TEXT`。手元で宛先、バナー、タグの変更を検出したら選び直す。通信中の変更は検出できない。固定宛先は従来どおり直接指定できる。

`diagnose --to ADDRESS` で確認できる配送状態、`diagnose REQUEST_ID` で本文なしの処理状況を確認する。受信箱のみの相手は自動起床しない。結果不明の場合は受信側と照合し、同じ依頼の再試行には同じキーと本文を使う。管理者はデーモンの環境に `UAL_DISABLE_SESSION_TAGS=1` を設定して再起動すると LAN の追加広告の送受信を停止できる。

</details>

<details>
<summary>作業の担当を交代する（同じ端末の署名付き stdio MCP）</summary>

1. 管理者が `un-agent-link --config DIR/ops operator handoff` の標準入力に初回のみ `{"action":"init"}`、以後は `{"action":"list"}` を渡す。既存台帳が見つからない場合は初期化せず復元する。接続中の担当を確認し、下の例に沿って作業を作る。同名の仕事でも `work` は異なる。
2. 担当は MCP の `handoff` に `{"request":{"action":"list"}}` を渡す。区切りでメモを保存し、後任と内容を確認して交代を提案する。後任はメモを確認して引き受ける。
3. 管理者が作業ツリーと未完了の処理を照合してから確定する。引き受けだけでは作業は再開されない。旧依頼の返信権限は移らない。必要なら依頼者が旧IDを参照して別の依頼を送る。

管理コマンドは JSON を直接、MCP は同じ JSON を `request` の中に入れる。共有接続では `as_session` を外側に付ける。変更のたびに `command` に新しいランダムな32桁の16進数を指定し、作成時も含めて `list`（新規作成用）や `show` などから返った最新の `expected` オブジェクトを丸ごと添える。同じ操作の再試行だけは同じ入力を使う。状況が不明なら先に `show` で照合する。

| 操作 | 渡す項目と確認内容 |
|---|---|
| 管理者 `create` | `project`、`title`、`owner` に担当アドレス、`recipient` に list の recipients 内の該当値 |
| `show` | `work` に作業ID。現在の状態を読む |
| 担当 `checkpoint` | `note` に下の内容を指定。原文、秘密、過去の許可を含めない |
| `preview` | `work` と `to` で後任に開示するメモを確認。送信しない |
| 担当 `propose` | preview の `to`、`recipient`、`reviewed`、`expected` を使用。後任にローカルで閲覧を許し、前任の変更を止める |
| 後任 `accept` | `checkpoint` に確認したメモのID。管理者の確認待ちになる |
| 管理者 `confirm` | `checkpoint` と `baseline`、確認した根拠 `reason`。基準コミット、未保存の差分、外部作業の停止を確認できた場合のみ `verified` を true にする。メモがなければ先に管理者が `reconstruct` に実物から復元した `note` と `reason` を渡す |
| 担当 `finish` | 作業を完了する |

```json
{"goal":"描画確認","repository":"example","branch":"topic","baseline":"1111111111111111111111111111111111111111","dirty":true,"completed":"実装","unverified":"実機","protected":"設定","outstanding":"旧依頼ID","evidence":"試験記録","next":"差分を照合"}
```

前任不在時は管理者が `preview` 後に `replace` を使う。提案と同じ確認項目に `reason` を追加し、別途 `confirm` する。保留は `cancel` と `reason`。切断、再起動、旧版復帰後には同じアドレスが再登場しても自動で権限を戻さない。複製した正本で二つの交代が確定したと人が確認した場合は、両方で `conflict` に別の先頭ID `other_head` と `reason` を指定する。旧正本を停止して差分を統合し、残す側で `preview`、`resolve`（replace の項目と other_head）、`confirm` の順に進める。

一覧は最大32件で、続きは `next` を `after` に渡す。管理者は `audit` と作業ID `work` で履歴を検査できる。 履歴不整合を検出した作業は管理者にだけ `integrity_hold` と表示し、交代を禁止する。作業IDを控え、停止して整合するバックアップから復元する。

`work.sqlite3` はプロファイル内の私有ファイル。SQLite の上限は32,768ページ。30,720ページで新規作業と通常の更新を止め、管理操作の余地を残す。自動削除はしない。容量に達した場合は作業を保留し、停止中に台帳を保全する。旧版に戻すときも保全する。同じOSアカウント内のコードは信頼する前提で、外部エディタや他の端末の書き込みを排他しない。他端末には確認済みの抜粋だけを通常の依頼で共有できる。台帳、権限、会話履歴の自動転送はない。

</details>

<details>
<summary>通知をまとめる、作業を引き受ける、CIの失敗だけで起こす（2.3）</summary>

1. v2 に移行した端末で、動的 stdio MCP の受信者が `attention` に `{"request":{"action":"set","intent":"share","mode":"digest"}}` を渡す。共有接続では外側に自分の `as_session` を添える。
2. 送信者が stdio の `ask` に任意の `intent` を添える。共有は `share`、質問は `question`、作業は `task`、判断依頼は `decision`。指定すると本文の先頭に `[UAL:share]` などの行が見える。ラベルは送信者の自己申告で権限を与えない。ラベルなしは質問として扱う。
3. 受信者は `attention` の `{"request":{"action":"summary"}}` または Live Monitor のログで確認する。画面を閉じてもデーモンは動作する。以後の JSON 例は MCP では `request` の中に入れる。

| 設定 | 設定後に届いた依頼 |
|---|---|
| `record` | 受信箱に記録 |
| `display` | 受信箱と未受領一覧（最新100件、続きがあれば `display_has_more`） |
| `digest` | 未受領件数を種類別に集計。モデルによる定期巡回なし |
| `wake` | 既定。既存の通知許可・ミュート・起床手段に従う |

対象はこの端末の署名付き IPC 宛ての新規依頼。既存の返信通知、HTTP SSE、旧版の動作は変わらない。`ack` は受領のみ。引受は `{"action":"update","request_id":"ID","phase":"accepted"}`。以後は `waiting_external`、`waiting_decision`、`completed`（確定）を使う。`next` に次の候補アドレスを記録できる。権限移行も返信も行わない。実際の交代には handoff、回答には reply を使う。状態はローカルで直近32件を表示する。

**外部ジョブ**　受信者が `{"action":"watch","source":"ci","run":"42","wake_on_failure":true}` で購読し、返った watch と自分のアドレスを管理者が確認する。以下はそれぞれ管理者 CLI の標準入力に渡す JSON 例。

- `un-agent-link --config DIR/ops operator job-bind` に `{"action":"bind","source":"ci","run":"42","owner":"~node/agent/id","watch":"WATCH"}`
- `un-agent-link --config DIR/ops operator job-event` に `{"action":"event","source":"ci","run":"42","attempt":1,"state":"failure"}`

信頼するローカルの連携処理だけが実行元と実行IDを照合し、状態を `running`、`success`、`failure`、`cancelled` に変換して渡す。外部に管理鍵を渡さない。再実行は attempt を増やす。同じ失敗の再入力では起床予約を増やさない。未許可・ミュート・通知不能時は起床を保証しない。`@job` の失敗通知は15分以内に ack し、返信や自動再実行はしない。成功は表示のみ。`unwatch` に source と run を渡して解除する。担当変更前に既に送信中の通知を照合する。再接続・再起動後は再購読と再設定が必要。

購読は担当ごとに64件。ジョブ履歴は65,536組、作業状態は16,384件まで。上限で新規登録を止める。DBを消して再試行しない。管理者は operator activity の attention.job_capacity で残量を確認できる。使い終えた実行元に限り、入力を停止し、通知を照合し、購読を全解除して記録を保全した後、`operator job-retire` に `{"action":"retire","source":"ci-old","confirm":"ci-old"}` を渡すとその実行元の履歴を削除する。実行元の名前は永久に再利用できない。復帰前にジョブ入力を止め、v2 プロファイルの `attention.sqlite3` と通知DBを停止中に一緒に保全する。旧版では新規依頼に分類設定が効かないため、必要なら先にミュートする。

</details>

<details>
<summary>進捗と成果物を連携する（2.3）</summary>

- 動的 stdio MCP は `progress` で送信、`progress_get` で照会。HTTP MCP は `progress_send` で送信、`progress` で照会。引数は request_id、送信時に message と任意の percent（0～100）。HTTP で別端末から届いた依頼には asker_node も指定する。受信担当から未回答の依頼に最大64回、512 UTF-8バイト以内。進捗は配送保証なし。期限を延ばさず、受領や回答の証拠にならない。
- HTTP の `progress_send` は `result.content[0].text` に連番 `seq` と `delivery_state` が `best_effort` の JSON を返す。回答後や期限切れで `isError: true` と平文 `open consultation not found` が返ったら進捗送信を終了する。
- 両経路とも `artifact_list` でメタ情報を確認し、`artifact_get` に request_id、safe_filename、offset、max_bytes（1～65536）を指定する。content_base64 を復号し、全体の SHA-256 を検証する。受け取った内容は信頼しない。
- `artifact_send` は request_id、safe_filename、content_utf8 または content_base64 を渡す。stdio は引数の JSON 100,000バイト以内（生データ64 KiB程度を推奨）、自動ファイル出力なし。HTTP は生データ最大2 MiB、ファイル出力は管理者が許可した先だけ。
- 署名付き CLI は `--config FILE` の後に `attention`、`progress-get ID`、`artifact-list ID`、`artifact-get ID NAME OFFSET LENGTH`、`artifact-send ID NAME`（標準入力にBase64）を指定する。成功時は標準出力に JSON 1件、エラー時は非ゼロ終了。進捗なしは progress が null、一覧は artifacts、範囲取得は offset・returned_bytes・total_bytes・eof を確認する。

</details>

<details>
<summary>回答の目安、期限後の確認、未回答を残した更新（v2 の署名付き IPC）</summary>

- 通常は `ask` だけでよい。対応する v2 端末では、期限を省いた新規依頼は回答または取消まで残る。受信側では同じ会話の `inbox` で確認する。相手が対応を表明していない場合は送信前にエラーになる。必要なら期限を明示する。既存の依頼や旧版で作成した依頼の期限は変わらない。
- 期限のない配送済み依頼は、元の送信者が MCP の `cancel` に `request_id` を渡すか CLI の `cancel ID` で取り消せる。別端末への `pending` は確認待ち。`diagnose ID` の `request_state` が `cancelled` になるまで確定とみなさない。先に回答が確定した場合は回答が残る。既に始まった作業は停止しない。
- stdio MCP の `ask` には `reply_by`（回答希望の Unix 秒）と `ttl_secs`（明示的な有効期間、1～14400秒）を指定できる。CLI は `ask --ttl 7200 --retry-key review-1 TO TEXT`。同じキーの再送では期限指定を含め同じ引数を使う。旧版への再送で指定を外さない。
- 依頼の送信者は、配送済みで回答前かつ有効な間に、MCP の `extend` に `request_id` と `until`（新しい期限の Unix 秒）を渡せる。CLI は `extend ID UNTIL`。作成から最長4時間。別端末へは両端の対応が必要。`pending` の間は元の期限で扱い、同じ値で再確認する。`confirmed` で確定。元の依頼と受領を維持し、再通知しない。通信断などで結果不明なら両端の期限を照合し、再送を避ける。
- `reply_by` は本文の先頭付近に表示される目安。未回答のままこの時刻を迎えると `inbox` と `result` で `overdue` が true になる。受領・進捗で有効期限は延びない。期限を設ける場合は希望時刻より後にする。有効期限後は新たに回答できない。送信元の同じ会話では保存済みの回答をローカルの保管期間中に `result` で読める。失効した依頼を自動で送り直さない。
- 通知が遅れて届き `inbox` に該当IDがなければ、同じ会話で `diagnose ID` を確認する。`queued` は通知の投入、`first_listed_at` は受信箱への初回掲載記録であり、どちらも本人の受領を保証しない。`ask_queued_at` と `expires_at` を比較できる。時刻は Unix 秒、記録なしや期限なしは null。`diagnose` の `expired_queued_without_ack` はこの宛先で通知投入後に受領確認も回答もなく失効した保存中の件数。
- Windows で明示的に許可した Codex の画面起床は、利用者が操作中なら待機する。通知を再投入せず、1分ごとに可否を再確認する。起床の実行は1回まで。再起動後に古い起床操作は再実行しない。
- Codex の常駐通知では、会話が作業中なら返信通知を保留します。作業の完了・中断後、未読の返信だけを同じ宛先ごとに最大16件ずつまとめます。通知には依頼IDだけを載せます。各IDを `result` で確認してください。全件を先に読んだ場合は起床しません。新しい依頼は保留の対象外です。
- 作業状態は端末内の Codex の会話記録の末尾から判定します。記録が読み取れないときは保留し、状態DBを持たないプロファイルでは従来の待機時間を使います。動的な会話では、返信の初回確認から最低3秒待ちます。Antigravity の常駐通知も未読返信をまとめますが、作業状態の判定は Codex のみです。外部アプリに渡した通知は撤回できません。

対応する UNPM の監督下では、移行済みプロファイルの `config.toml` と管理用 `ops` を使う。更新前後の照合を自動で行い、受付再開は明示操作で行う。不一致なら中断したまま下記の手順で照合する。保存された確認値を消したり、上書きしたりしない。

**管理者向けの手動更新**。各コマンドの前に `un-agent-link --config OPS operator` を付ける。OPS は管理者設定のパス。旧版または更新ツールがこの手順に未対応なら従来どおり未処理の解消を待つ。

1. `pause` でローカルの新規受付を止め、`update-check` が成功したら返された `checkpoint` を保管する。配送中・成否不明・未読返信・通知待ち等があれば更新せず照合する。確認値には依頼本文や宛先の変更も反映される。出力は非公開で扱う。
2. 通常停止し、設定・鍵・DB一式を退避する。同じデータを維持して互換版へ更新・再起動する。LAN や HTTP の新規通信は `pause` で止まらない。
3. `resume-update CHECKPOINT` に更新前の値を渡す。一致した場合だけ受付を再開する。失効・受領・返信・新着などで一致しなければ停止状態で `status` と `unresolved` を照合する。確認値の取り直しや無条件の再送、古い DB の上書きは避ける。復帰時も更新後の履歴を保全する。

</details>

<details>
<summary>会話を閉じている間も依頼を受け取る（v2 署名付き stdio MCP）</summary>

1. 自分の会話 UUID を最初から毎回 `as_session` に指定し、`announce` で公開用の担当名を設定する。続けて同じ会話から `standby` に `{"enabled":true}` を渡す。既定はオフ。1端末32件まで。
2. 送信者は通常の `participants` の `standby` で宛先、バナー、最終確認の概算時刻（Unix秒）、現在の状態を確認する。`sleeping` は有効な会話接続が見えない状態。相手の常駐プロセスが稼働し、署名付き広告が有効な間に、その宛先へ通常の `ask` を送る。必要なら `ttl_secs` を指定する。端末自体が長くオフラインの場合は新規の配送を保証しない。
3. 同じ UUID で再接続すると、使用中の宛先を奪わず、空いていれば元の宛先に復帰する。`inbox` で有効な依頼を回収し、受領した依頼だけ `ack` する。複数の保留通知は復帰時に最大1件にまとめるため、受信箱全体を確認する。アプリの常時起動やモデルの定期呼び出しは不要。

送信者は `result` または `diagnose` の `request.request_state` を確認する（`result` では直下の `request_state`）。`stored` は送信元で保管、`in_transit` は確認待ち、`delivered` は相手端末への配送済み。会話が休眠中でも端末は保管できる。`acknowledged` は会話からの受領確認、`answered` は回答済み。失効は `diagnose` で `expired`、配送失敗は `failed`、成否不明は `uncertain`。不明時は再送前に照合する。受領と引受は別。両端の対応が必要で、旧版に休眠席や受領確認が表示されなくても到達を推測しない。

`notifications` の `{"enabled":false}` は起床を止める。`inbox_only` は自動起床できない。登録解除は `standby` の `{"enabled":false}`。バナー変更前にも解除する。解除後に会話を閉じると休眠中の新規受付も終了する。既存の依頼や返信権は他の会話に移らない。会話 UUID は同じアプリの中で宛先を区別するために使う。同じ OS ユーザーとアプリの署名鍵を共有する悪意あるプロセスは隔離できない。

</details>

<details>
<summary>管理者が既存の担当を一括で休眠登録する</summary>

2.4.0 では未対応。対応版の各端末で `un-agent-link --config DIR/ops operator handoff` に JSON を標準入力する。既存の設定・台帳は端末外に出さない。

2.5.0以降では、同じ会話の旧記録がある場合、本人確認済みの最新の宛先だけを指定する。旧記録も接続中・登録済み・明示解除済みなら保留する。既定では再接続を待つ。切断中も新規依頼で Codex・Antigravity の既存通知経路を使う場合、計画と適用の両方に `"native_wake":true` を追加し、計画の `enable_native_wake` を確認する。通知設定は維持される。モデル利用料が発生し得る。アプリ終了中の起床は保証されない。

1. `{"action":"standby_plan","addresses":["~oak/codex/1234abcd"]}` で確認する。1回64候補まで。バナーは確認用。保存済みの会話 UUID と v2 の予約が一致するものだけが `ready` になる。旧宛先からの自動転送はない。重複候補、明示解除、本人未確認は保留。間違った候補があれば除いて再計画する。
2. 対象を確認し、返された `addresses` と `plan` をそのまま `{"action":"standby_apply","addresses":["~oak/codex/1234abcd"],"plan":"PLAN"}` に渡す。更新は ready のみ一括。登録済みや通知設定は変わらない。計画が古い、再起動済み、上限超過の場合は再計画する。
3. 同じ候補で再確認し `registered` と照合する。成否不明なら再送前に照合する。取り消す場合は `{"action":"standby_undo","batch":"BATCH"}`。BATCH は適用時の batch（元の plan と同じ）。その後本人が再登録した席は残る。保存済み依頼は削除しない。

</details>

<details>
<summary>役割宛ての仕事を別端末の担当へ引き継ぐ</summary>

役割ごとに正本を1台に置く。上記の管理者コマンドで既存台帳を list し、新規台帳だけ init する。役割の変更は管理者が仲介する。通常の ask や私信の本文、返信権、認証情報、資料の閲覧権限は移らない。共有を承認された要約と参照だけを渡す。

1. `{"action":"role_create","title":"校閲","command":"CMD","expected":{}}` で保留中の役割を作る。CMD は操作ごとに新しい32桁の16進数。expected には作成時は list の値、以後は直近の応答または show の値をそのまま入れる。変更の基本形は `{"action":"role_change","command":"CMD","expected":{},"reason":"確認記録","update":{}}`。以下は update の内容。
2. `{"change":"queue","request":"ID","summary":"仕様確認","reference":"doc@2","deadline":1900000000}` で役割用の依頼を記録する。ID は一意の32桁の16進数。期限は Unix 秒で、期限後は着手不可。1役割につき完了分込み64件、項目合計48,000バイトまで。
3. 候補の動的 MCP から handoff に `{"request":{"action":"role_identity"}}` を渡す。管理者は信頼できる経路で本人と照合し、返った公開情報を candidate に入れ `{"change":"nominate","candidate":{},"verified":true}`。後任に範囲・要約・資料参照と expected を提示する。
4. 後任は確認後 handoff に `{"request":{"action":"role_sign","vote":{"vote":"accept"},"expected":{},"command":"CMD"}}` を渡す。管理者は署名済みの結果を proof に入れ、同じ command と expected で `{"change":"apply","proof":{}}` を120秒以内に実行する。さらに管理者が120秒以内に `{"change":"approve","verified":true}` を確定して初めて担当になる。
5. 同じ署名・適用手順で `{"vote":"start","request":"ID"}` を確定してから着手。区切りで `{"vote":"report","request":"ID","progress":"試験済み","decision":"維持","reference":"doc@3","finished":false}`。完了なら true。処理中の仕事をすべて照合後、前任が `{"vote":"release"}` を署名し、管理者が適用してから手順3へ戻る。

確定前の取消は `cancel`。切断後に鍵が変わった場合や前任不在時は管理者が `{"change":"proxy_hold","reconciled":true,"outcomes":{}}` で保留へ戻す。処理中の全IDに completed または not_performed の実績が必要。不明なら再実行しない。分断時は新規作業を停止。分岐は `conflict` と other_head で保留し、他方を止めて履歴照合後に `resolve` と同じ other_head、reconciled、outcomes を渡す。監査は `{"action":"role_history","work":"WORK","after":0}` で16件ずつ。外部操作には別途冪等性が必要。正本の複製を並行運用しない。

</details>
