# 更新履歴

[English](./CHANGELOG.md) | [日本語](./CHANGELOG_ja.md)

このプロジェクトの重要な変更はすべてこのファイルに記録されます。

フォーマットは [Keep a Changelog](https://keepachangelog.com/ja/1.0.0/) に基づき、
[セマンティック バージョニング](https://semver.org/lang/ja/) に準拠しています。

## [未リリース]

### セキュリティ

- **根拠の機械検証**（`verify.py`、#55）: 解析後、モデルの所見をすべてスキャン対象と
  照合します。存在しないファイルの所見は破棄し、別の行で見つかった引用は位置を直し、
  見つからない引用の所見は残して `evidence_verified: false` を付けます。理由ごとの件数は
  `summary.json` の `verification` に記録します
- openai エンジンは、モデルが開いたプリパス候補のファイルを記録し、開いていないものが
  あれば最終回答を受け入れる前に1回だけ再指示します（`summary.json` の `candidate_coverage`）
- プロンプトのデータブロック（`--context`、プリパスの事実）は実行ごとに乱数の接尾辞を
  付けたタグで包み、データ内の偽の閉じタグでブロックを終えられないようにしました
- openai エンジンのツールは `.git`（認証情報付きのリモートURL）を読まなくなりました
- 行番号は Git と同じく LF だけを改行として数えます（CRLF は1つの改行、単独の CR は普通の文字）。これまではフォームフィード、
  U+0085、U+2028、U+2029 で後ろの行番号がずれていました
- プリパスの候補を追加: ラテン文字と似た文字を混ぜた語（同形異字）、U+0085・U+2028・U+2029、
  HTTP・認証情報付き・既定以外のレジストリを指す lockfile の項目
- 正当な異体字シーケンス以外の異体字セレクタをプリパスの `high` 所見にしました（CWE-1427）。
  1個で見えない1バイトを表せるためです。ハングルのフィラー、方向マーク、ソフトハイフン、
  不可視の数学演算子などの不可視の書式文字を候補に加えました
- openai エンジンは早期終了をクラッシュにもクリーンな合格にもしません。最終リクエストは
  同じツール定義のままツール呼び出しを拒否し（最大2回）、報告されたコンテキスト長の85%に
  達したリクエストや打ち切られた生成は `stopped: context_limit` で終了し、回答のない早期終了は
  所見0件の `incomplete` になります（#67）。60%を超えると古いツール結果を消して（直近の
  6件は残す）続けます
- `read_file` は 2,000 文字までの行を切らずに返し（以前は 500）、1回の結果は
  60,000 文字で止めて続きの offset を示します。プリパスの `long_line` の死角は
  2,000 文字超からになります
- `language` は `en` か `ja` だけを受け付けます（MCP ツールでは任意の文字列がシステム
  プロンプトに入っていました）。Webhook の URL は http か https に限ってリダイレクトに従わず、Action は改行を含む出力先を拒否し、レポートの対象パスは
  バッククォートで閉じられないコードスパンで表示します

### 追加

- openai エンジン用の `--reasoning-effort`、`SAIS_REASONING_EFFORT`、プロファイルの
  `reasoning_effort`（#66）
- `--exclude GLOB`（繰り返し可）で、生成物などのパスをプリパスとエンジンのツールから外し、
  `prepass.exclusions` に記録します
- `summary.json` の `diagnostics`（openai エンジン、メタデータのみ）: リクエストごとの結果、
  finish_reason、所要時間、トークン、サイズ。error summary にも `engine`、`duration_ms`、
  `total_tokens`、`provenance` を記録します。空の回答は1回だけ再試行します（#68）

- 所見の未知のseverity・confidenceを`info`・`medium`へ丸めず、runを失敗
  （終了コード2）させるよう変更。`--base-url`（ローカルLLM）で使うテキスト解析経路では、
  modelが「重大」や「severe」と出力するとcriticalの問題が`info`になりgateを通過していた
- absolute、`~`始まり、URI scheme・drive letter始まり、backslashまたは`..`を含む所見のfile pathを書き換えずrunを失敗
  させるよう変更。CWEはnative schemaが要求する`CWE-<n>`形式へ正規化する
- テキストfallback parserで、検証に失敗した所見blockを読み飛ばさないよう変更。
  スキャン対象リポジトリから引用された「clean」blockが採用結果になることを防ぐ
- `openai`エンジンの`read_file`・`grep`ツールで、切り詰めた行を黙って切らず
  `[line truncated: N more characters]`と明示するよう変更。空白の後ろに隠したコードが
  完全な行に見えることを防ぐ
- **決定論プリパス**（`prepass.py`）を追加。エンジン前にモデルを使わず実行する。
  双方向制御文字（Trojan Source、CWE-451）と不可視のUnicodeタグ文字（CWE-1427）は
  エンジンが消せない`high`の所見にするため、プロンプトインジェクションで「問題なし」と
  答えさせても隠せない。AIツール向けの指示らしい文、ゼロ幅文字、エージェント設定ファイル、
  インストールフック、CI設定、長いエンコード文字列は判断すべき候補として、読み取りツールで
  全体を見られないファイルや行は死角としてエンジンに渡す。結果は`summary.json`の`prepass`に記録する
- スキャンプロンプトの対象に、悪意あるコードの混入（バックドア、難読化ペイロード、
  インストールフック、CIの改ざん）とAIツール向けのコンテンツを追加

### 変更

- project licenseをSPDX expression `MIT`で宣言し、Claude Agent SDKを必須依存から
  明示的な`claude` extraへ変更
- 共同開発に備え、配布物へ含める第三者通知、コード由来、コントリビューションの
  license要件を追加
- release SBOM生成と配布物license検証を追加

## [0.3.0] - 2026-08-25

### 追加

- **native artifact schema version 1**：`summary.json`と`findings.json`で、UUID
  `run_id`、UTCの`generated_at`、tool version、runの`status`、解決済みのGitまたは
  filesystem subject identityを共有する
- **成果物の完全性metadata**：native output descriptorに各成果物の相対path、
  SHA-256 digest、byte数を記録し、summaryの件数をfindingsと照合する
- **OpenAI互換read-only engine**：OpenAI互換local endpointへ接続し、sandbox化した
  `read_file`、`glob`、`grep`だけを公開する組み込みagent loopを追加
- `quality-keeper`とのリポジトリ間適合テスト用に、正本JSON Schemaと、実runnerを
  通して生成する決定論的なcompleted、incomplete、error fixtureを追加

### 変更

- **native形式の破壊的変更境界**：0.3.0のschema version 1成果物は、公開済み
  0.2.0の`summary.json`・`findings.json`形式と互換ではない
- nativeの`findings.json`と`summary.json`を常に出力し、`--format`ではSARIFや
  Markdownなど追加の派生成果物を選択する
- 出力directoryのlock、古いsummaryの無効化、各fileのatomic replace、完了マーカー
  としての`summary.json`最終確定を導入
- completed、incomplete、errorを明示する。確定処理開始後の実行失敗では、可能な
  範囲でschema-validな`status: "error"` summaryを出力する。終了コードの意味は
  0（pass）、1（local gate failure）、2（execution error）のまま維持する

## [0.2.0] - 2026-08-09

### 追加

- **エージェント向けサマリ出力**：すべてのスキャンで `summary.json`（重要度別件数・ゲート判定・終了コード・所要時間・出力パス）を書き出すようになりました。`scan --json` で同じオブジェクトを stdout に1行 JSON として出力できます（エージェント・スクリプト向け）
- `AGENTS.md`：コーディングエージェント（Claude Code・Codex・Cursor・VS Code エージェント等）向けの利用契約（実行コマンド・終了コード・出力スキーマ・所要時間の目安）
- README にロードマップを追加（MCP サーバー・webhook 通知・GitHub Action・バッチスキャン・差分スキャン・トリアージ）
- **MCP サーバー**：`sais mcp` でスキャナーを MCP（Model Context Protocol）サーバーとして stdio 起動できます（Claude Code・VS Code・Cursor・Codex 等の MCP クライアント向け）。ツールは `scan_repository`・`get_summary`・`get_findings` の3つ。オプションの `mcp` エクストラが必要（`pip install 'security-ai-scanner[mcp]'`）。スキャン出力は一時ディレクトリに書き出し、スキャン対象リポジトリ内には書き込みません
- **Webhook 通知**：`--notify-webhook`（または `SAIS_NOTIFY_WEBHOOK`）で完了・失敗時に実行サマリを POST。`--notify-format` で `generic`（JSON）／`discord`／`slack` を選択。チャット形式は重要度別件数のみで所見詳細は送りません。通知失敗はスキャンの終了コードに影響せず、webhook URL は表示しません
- **GitHub Action**：composite action（`action.yml`）を同梱。スキャナーのインストールとスキャン実行を行い、`sarif-file`／`summary-file`／`exit-code` を出力します（`codeql-action/upload-sarif` との連携用）
- **Claude Code スキル**：`skills/sais-scan/SKILL.md` を同梱。`sais` を実行して JSON サマリを読み、所見をレビュー観点として報告するスキルです
- **ローカルLLM対応**: `--base-url` で自社ホストの Anthropic 互換推論サーバーを指定してスキャンできます。リポジトリの内容が自社インフラの外に出ません
- ローカルエンドポイント用の `--auth-token`、構造化出力を制御する `--structured-output` / `--no-structured-output`
- `--base-url` 指定時は、エージェントが使うモデルスロット（opus / sonnet / haiku / サブエージェント）をすべて `--model` に固定します（ローカルサーバーは通常ひとつのモデルしか提供しないため）
- `--base-url` 指定時は、ホスト型 API の認証情報（`ANTHROPIC_API_KEY`・`CLAUDE_CODE_OAUTH_TOKEN`）をエージェント子プロセスの環境からクリアします（ローカルエンドポイントより優先されるのを防ぐため）

- **CI**: Linux / Windows / macOS × Python 3.11・3.14 のテストマトリクスと、スキャンプロンプトが wheel に同梱されることを検証するビルドジョブ
- **リリースワークフロー**: タグ push を起点とする PyPI 公開と、手動実行の TestPyPI 公開。いずれも Trusted Publisher (OIDC) 認証で API トークンを保存しません。PyPI ジョブは git タグと `pyproject.toml` の version が食い違う場合に公開を中止します
- GitHub Actions を可変タグではなくコミット SHA で固定し、更新は dependabot が PR で提案します

### 変更

- **Python 3.11 以上が必須になりました**（従来は 3.10）
- `--base-url` 指定時は構造化出力を既定でオフにし、フェンス付き JSON ブロックを要求して解析する方式に切り替えます
- 自社ホストのエンドポイント利用時は、エンジンがトークン数から算出するコスト概算を表示しません（課金が発生しないため）

### セキュリティ

本リポジトリ自身の自己スキャンで検出した3件の指摘への対応（[#14](https://github.com/elvezjp/security-ai-scanner/issues/14)）:

- **非構造化出力モードでのCIゲート回避** (SAIS-0001, CWE-345): 所見のパース対象をエージェントの最終応答のみに限定し、スキャン対象（信頼できない）リポジトリの内容を引用し得る途中経過テキストは使わなくなりました。スキーマ適合の JSON ブロックが複数見つかった場合は、どれかを黙って採用せずスキャンをエラーにします
- **認証トークンの露出** (SAIS-0002, CWE-214): `--base-url` 用の認証トークンを環境変数 `SAIS_AUTH_TOKEN` でも渡せるようにしました。コマンドライン引数はプロセス一覧やシェル履歴に露出する旨をヘルプと README に注記しています。`--auth-token` を明示指定した場合は空文字であっても環境変数より優先します
- **レポートへの Markdown 注入** (SAIS-0003, CWE-116): 該当箇所（evidence）を囲むコードフェンスの長さを内容に応じて動的に決め、埋め込まれたバッククォートでフェンスを早期に閉じられないようにしました。タイトルは1行に正規化し、説明・推奨対応・総評中のブロック開始記号（ATX見出し・コードフェンス・Setext下線／区切り線 `===`・`---`・`___`・`***`）はエスケープします

## [0.1.0] - 2026-07-29

### 追加

- 初回リリース
- リポジトリディレクトリをエージェント型セキュリティスキャンする `security-ai-scanner scan` コマンド（短縮エイリアス: `sais`）
- 読み取り専用ツールポリシー付きの Claude Agent SDK エンジン（許可は Read / Glob / Grep のみ。Bash・Write・Edit・ネットワークツールは禁止）
- JSON Schema 制約付き構造化出力による所見生成（タイトル・重要度・確度・ファイル/行・CWE・該当箇所・推奨対応）
- GitHub Code Scanning 互換の SARIF 2.1.0 出力（`findings.sarif`）
- JSON 出力（`findings.json`）と Markdown レポート（`report.md`）
- CI ゲート: `--fail-on {critical,high,medium,low,info,none}`。しきい値以上の所見があれば終了コード 1
- レポート言語の日英切り替え（`--language`）
- ユーザー指定のスキャンコンテキスト（`--context`）。信頼できない解析入力として扱われます
- 将来のバックエンド追加に備えたエンジンアダプタ層（`--engine`、既定は `claude`）
- Python ライブラリ API: `ScanConfig` / `run_scan`
- 所見検証・SARIF 出力・レポート生成・オーケストレーション・CLI を対象としたテストスイート（44 テスト）

### 補記

- スキャン手法は [OpenAI Codex Security](https://github.com/openai/codex-security) の設計にインスパイアされた独立実装です。両プロジェクトの間でコードの共有はありません。

## リンク

- [リポジトリ](https://github.com/elvezjp/security-ai-scanner)
- [Issueトラッカー](https://github.com/elvezjp/security-ai-scanner/issues)

## バージョン比較

| バージョン | 主な機能 |
|------------|----------|
| 0.3.0      | schema version 1のnative artifact、run identity、完全性metadata、atomic publication、明示的なincomplete/error状態、OpenAI互換read-only engine、リポジトリ間適合fixture |
| 0.2.0      | ローカルLLM対応（`--base-url`）、エージェント向けサマリ出力（`--json`）、MCPサーバー、webhook通知、GitHub Action、Claude Codeスキル、自己スキャンのセキュリティ修正、Python 3.11以上必須 |
| 0.1.0      | 初回リリース — エージェント型スキャン、SARIF/JSON/Markdown出力、CIゲート |
