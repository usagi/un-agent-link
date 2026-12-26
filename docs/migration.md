# v1 → v2

## 日本語

**全端末を停止して移行する。** 自動化するのはプロファイル変換、バックアップ、端末の再登録。サービスの停止・起動とクライアント切替のタイミングは管理者が決める。実行ファイルを更新しただけでは移行しない。

1. 全端末で新規受付を止め、未回答・未読・転送中・成否不明と通知を照合する。監督の自動再起動を止め、v1 と MCP クライアントを終了する。各端末で下の plan を実行する。
2. v1 管理端末を1台選んで create を実行し、5分以内に指定した全端末から join を実行する。例の IP は管理端末の LAN アドレスに置き換える。単独なら IP と端末一覧を省く。参加端末は全員が揃うまで待つ。
3. 全コマンドの成功と同じ cluster_id_hex を確認し、各端末で start を実行する。別端末からも doctor の信頼状態と MCP の participants、試験宛先への往復を確認してから業務を再開する。

### 既存のstdio MCPと自動起床を使い続ける場合

管理側と参加側で移行が成功し、全端末のクラスタIDが一致したら、停止中に各端末で以下を実行する。上記手順3の起動方法を置き換える。

```text
un-agent-link v2 migrate enable-ipc OLD OUT
un-agent-link start --dir OLD
un-agent-link v2 doctor --dir OUT/profile --json
```

既存のサービスが同じ `start` を実行する場合はサービスから一度だけ起動する。旧プロファイルの署名付きIPC、会話の登録情報、通知設定とClaudeの監視を使い、ネットワーク配送にはv2だけを使う。旧アプリの登録は変更しない。IPCの既存クライアントは再登録に対応していれば接続を維持できる。再登録に失敗した場合だけ作業の区切りで再読込する。起床には既存のアダプターと端末上でのアプリの対応が必要。HTTP登録への変換と併用しない。

`OUT/profile` 内の通知用DBも保全する。IPCの受領はその端末での通知確認。旧版の履歴や進捗の転送は対象外。停止前に両端で残件とv2の送信待ちを確認する。復帰時は全端末を停止し、下記の `rollback` で起動先の指定も解除してから旧版に戻す。

期限切れで成否不明の通知だけは、記録を照合して再送しないと判断した場合に限り、`plan`、`create`、`join` の末尾に `--hold-expired ID:ask,ID:reply` を付けられる。対象端末が示す全件を表示順に指定する。元の状態と退避DBは成否不明のまま残り、移行記録にIDと種別を保存する。期限内の残件には使えない。

通知オフの宛先は `enable-ipc` 時に引き継ぐ。以前の IPC 移行から更新する場合も初回起動時に一度だけ旧設定の通知オフを追加する。移行後に変更した通知設定は復帰前に旧設定と照合する。v2 の端末管理には移行先のプロファイルを使う。従来の添付送信は使えない。1端末の公開セッションは HTTP と IPC 合計で64件まで。上限を超える会話は他端末から発見できない場合がある。

## English

### Keep existing stdio MCP clients and wake adapters

After step 2 below succeeds everywhere, check the cluster IDs. For this mode, replace the startup in step 3 with the commands above. Run `enable-ipc` offline on each node. Start the existing service once if it already runs `start --dir OLD`. The signed local endpoint uses existing registrations, notification settings and Claude monitors. Only v2 handles network delivery. Keep the existing stdio registrations. Reload clients that cannot re-register at a work boundary. Wake requires a configured adapter and host support. Do not combine this mode with HTTP client conversion.

Preserve the notification database in `OUT/profile`. IPC acknowledgements confirm local notices. Prior message history and cross-node legacy progress updates are excluded. Check pending work on both sides including the v2 outbox. Stop all nodes and run the rollback procedure below to clear the startup selection before reverting the executable.

If inspection confirms that expired uncertain notices must remain on hold without replay, append `--hold-expired ID:ask,ID:reply` to plan, create or join. Supply the exact list printed on that node in order. Both the original and backup retain the unknown outcome. The migration receipt records IDs and types. Live unresolved work still blocks migration.

Muted recipients carry over during `enable-ipc`. Upgrades from earlier IPC migrations also import the old mutes once on first start. Reconcile subsequent changes before rollback. Manage v2 members using the migrated profile. Legacy artifact sending is disabled. The per-node discovery limit is 64 sessions across HTTP and IPC. Additional conversations may not be visible to peers.

**Offline migration.** Profile conversion, backup and enrollment are automatic. The operator controls service lifecycle and client cutover. Updating the executable alone leaves v1 active.

1. Pause intake everywhere. Reconcile unanswered work, unread replies, transfers, notifications and uncertain deliveries. Disable automatic restarts, stop v1 and MCP clients, then run plan on each machine.
2. Choose one v1 administrator. Run create there and join from each listed member within five minutes. Replace the example IP with the administrator’s LAN address. Omit the address and member list for a standalone conversion. Members wait for the complete group.
3. Require success everywhere and matching cluster_id_hex values. Start every node. From another terminal check trust with doctor, confirm remote participants via MCP, and exchange a test request and reply before resuming work.

```text
un-agent-link v2 migrate plan OLD
un-agent-link v2 migrate create OLD OUT 192.0.2.10:28443 elm fir
un-agent-link v2 migrate join OLD OUT 192.0.2.10:28443
un-agent-link v2 start --dir OUT/profile
un-agent-link v2 doctor --dir OUT/profile --json
```

<details>
<summary>移行範囲・中断時の扱い / Scope and interruption</summary>

OLD は v1 クラスタのディレクトリ。OUT は OLD の外にある新しいパス。自分だけがアクセスできる場所を選ぶ。v1 の CA で一時的な相互 TLS 接続を認証し、管理側の署名付き失効一覧と参加端末名を検査する。v2 の CA と各端末の鍵を新規作成する。管理権限は create 側だけに与える。端末名・説明・タグ・有効な固定宛先・TLS 接続先と待受・マルチキャスト設定を変換する。必要なら create と join の末尾に `--mcp-port PORT` を付ける。既定は 47890。

OUT/v1-backup に直下の通常ファイルと存在する場合は SQLite の整合コピーを保存する。鍵を含むため共有禁止。元の OLD 全体も保管する。添付ディレクトリ、過去の相談、セッション、返信言語、通知・起床設定は元の環境に残る。分散処理中の切断では一部だけ完了し得る。1台でも失敗したら全員起動せず、pending を手動で昇格させない。すべての移行処理の終了を確認してから、元の v1 を再開するか、全端末で別の新しい OUT へやり直す。

OLD is a v1 cluster directory. Use a new OUT outside OLD under an owner-only parent. The v1 CA authenticates a temporary mutual TLS exchange. The issuer checks its signed revocation list and the member names. Only create becomes a v2 administrator. Conversion generates a new CA and local keys, preserving node name, description, tags, active fixed mailboxes, TLS endpoints and multicast settings. Append `--mcp-port PORT` to create or join to override 47890.

Keep OLD intact, including subdirectories. OUT/v1-backup holds top-level regular files including private keys and a consistent SQLite snapshot if present. Keep this private. History, attachments, sessions, language, notifications and wake hooks remain with v1. Partial completion across machines is possible. If any command fails, start none of the new profiles. Never promote pending manually. Wait for all commands to exit, then restart v1 or repeat the whole migration with fresh output directories.
</details>

<details>
<summary>MCP・復帰 / Client cutover and rollback</summary>

両デーモンとアプリを止めた状態で、明示したファイルの既存登録だけを変換する。元の実行パスと設定パスが一致する場合に限る。対応名は codex、claude-code、antigravity、cursor。Claude Desktop の stdio 専用構成は上記の enable-ipc を使う。diff が示す環境変数にアプリ別トークンを安全に渡せる場合だけ apply する。token issue の出力は秘密。ログに残さない。既存トークンがある場合は再発行しない。

With both daemons and the app stopped, convert only a matching v1 registration for the same executable and profile paths. Supported dialects are codex, claude-code, antigravity and cursor. Use enable-ipc above for Claude Desktop stdio. Only apply if the client supports the environment variable shown by diff. Supply the per-agent bearer securely. Token issuance prints a secret. Never log it or reissue an existing token.

```text
un-agent-link v2 migrate mcp OLD OUT diff codex FILE
un-agent-link v2 token issue --dir OUT/profile --agent codex
un-agent-link v2 migrate mcp OLD OUT apply codex FILE
```

v1 の期限切れ転送は旧版と同じく受付停止判定から除外する。成否不明の通知は、照合済みの期限切れ全件を `--hold-expired` で保留する場合に限り移行できる。v2 の終了済み相談に成否不明の配送や、返信・受領確認・添付を含む配送処理開始後の失敗（送信前に期限切れになったものを含む）があると、rollback は対象の ID を表示して停止する。双方の記録を照合した後に限り、末尾に `--reconciled ASKER/ID ...` で全件を指定する。添付は明示的な再送で試行回数がリセットされるため失敗をすべて対象にする。一覧には未終了の相談も含む。未処理や配送中には使えない。件数が多い場合は `un-agent-link v2 migrate unresolved OLD OUT` の一覧を照合し、同じ順で1行1件の UTF-8（BOMなし）ファイルを作成して `--reconciled-file FILE` で渡す。履歴は既定で7日後に削除される。移行から7日以上経つと過去の成否不明を列挙できない可能性がある。DBの消失や復元でも記録が欠ける。日数を問わず別途保全した記録を双方で照合し、確認できた場合だけ OUT の直後に `--history-reviewed` を付ける。

復帰時は全端末の v2 未処理を照合し、アプリと v2 を停止。変更した登録ごとに restore を行い、全端末で rollback 成功後に全端末の v1_credentials_valid を確認する。false の場合は復元済みの v1 設定で有効期限と失効を診断し、管理者による証明書更新または再参加を済ませてから再開する。移行後に編集したファイルの自動復元は拒否する。v2 のデータは残り、自動再送はしない。

Expired v1 transfers follow v1 drain rules. Uncertain notices block migration unless the exact reviewed expired set is held with `--hold-expired`. Rollback checks ambiguous outcomes and all failed transfers claimed by the worker (even before actual transmission), including replies, receipts and artifacts. Only after reconciling both sides, append `--reconciled ASKER/ID ...` with the exact set of listed IDs. All failed attachments count because explicit retries reset the attempt counter. This cannot bypass open or in-flight work. For large lists use `un-agent-link v2 migrate unresolved OLD OUT`. After checking each entry supply the same ordered IDs with `--reconciled-file FILE` (one per line, UTF-8 without BOM). Records expire after the default seven-day retention period. At seven days from migration the list may no longer include all ambiguous deliveries. The list can also include open work, which still blocks rollback. DB loss or restoration can leave gaps even after trust recovery. Regardless of age, only after checking separately archived records on both sides, put `--history-reviewed` immediately after OUT.

IPC 移行後に生じた期限切れの成否不明通知も、両端の記録を個別照合した場合に限り `rollback` の末尾に `--hold-expired ID:ask,ID:reply` を付け、表示順で全件を指定できる。元データは保全し、照合した一覧を `OUT/rollback-held-notices` に記録する。

If new IPC notices expired with unknown outcomes, review both endpoints before appending `--hold-expired ID:ask,ID:reply` to rollback. Supply the complete ordered list. The journal is preserved and the reviewed list is recorded in `OUT/rollback-held-notices`.

Before rollback reconcile work everywhere and stop all apps and v2 daemons. Restore each migrated registration. Changed client files require reconciliation. After all rollback commands succeed, check v1_credentials_valid everywhere. If false, diagnose expiry and revocation and obtain administrator renewal or re-enrollment before resuming v1. Rollback retires the v2 configuration in place and preserves data without replay.

```text
un-agent-link v2 migrate mcp OLD OUT restore codex FILE
un-agent-link v2 migrate rollback OLD OUT --history-reviewed
un-agent-link start --dir OLD
```
</details>

移行後の `operator pause` はローカル IPC からの新規依頼を止める。ネットワーク受信は続く。`operator freeze` は v2 では使用できない。全端末のデーモンを停止してから未処理分を照合する。同じ依頼 ID が別ノードから届いた場合、IPC では受信側に別の ID が表示される。返信には受信時の ID を使う。

After migration, `operator pause` controls local IPC intake only. Network traffic continues. v2 rejects `operator freeze`. Stop all daemons before offline reconciliation. If two nodes use the same request ID, the receiving IPC client sees a separate local ID for the second request. Reply using the ID in your inbox.

固定宛先は `端末名-エージェント名` で表す。端末名に `oak` と `oak-west` のような組み合わせを使わない。移行時に管理端末がこの組み合わせを拒否する。後から端末を追加するときも同じ規則を守る。

Fixed IPC addresses use `node-agent`. Avoid pairs of node names such as `oak` and `oak-west`. The migration coordinator rejects these ambiguous prefixes. Follow the same rule when adding nodes later.

IPC では固定宛先の端末名・区切り・エージェント名は合計64文字まで。更新前に保存していない一時宛先は初回再接続で変わる場合がある。IPC 移行後の復帰では、有効な自端末発の全回答に IPC の取得記録が必要。HTTP だけで取得した回答がある場合は期限が切れるまで復帰できない。

Limit fixed IPC addresses to 64 characters including the separator. Unsaved temporary addresses can change on first reconnect after upgrade. Rollback from IPC requires IPC fetch receipts for all unexpired local answers. For answers retrieved only via HTTP, wait for expiry.
