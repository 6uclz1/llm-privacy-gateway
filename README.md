# LLM Privacy Gateway

Codex と Claude Code がLLMへ送るテキストを、ローカルで動く
[OpenAI Privacy Filter](https://github.com/openai/privacy-filter)に通すループバック専用ゲートウェイです。
OpenAI Responses APIとAnthropic Messages APIを透過し、検出結果に応じて監査、拒否、または仮名化します。

> [!WARNING]
> Privacy Filterは匿名化保証やコンプライアンス認証ではありません。日本語や独自の識別子では
> 誤検出・見逃しがあり得ます。高感度データには、組織固有の評価と追加ルールを併用してください。

## 機能

- 公式`opf.OPF` APIとViterbiデコーダーを使ったローカル推論
- `audit`、`deny`、`redact`の3モード
- OpenAI `POST /v1/responses`を含む `/openai/v1/*` の透過
- Anthropic `/v1/messages`、`/v1/messages/count_tokens`を含む `/anthropic/v1/*` の透過
- SSEをバッファしないストリーミング中継
- HMACベースの安定した仮名（生値との対応表は保存しない）
- 本文・検出値を保存しないJSONL監査ログ
- Codex設定、Claude Code設定、Claude Code hooks設定の生成
- 日本語の合成評価データと評価スクリプト
- Cloudflare Worker、Access、Tunnelを使うサーバープロファイル
- APIとOPF推論を分離した認証付きマイクロサービス構成

## セットアップ

Python 3.11以降と[uv](https://docs.astral.sh/uv/)を利用します。

```bash
git clone https://github.com/6uclz1/llm-privacy-gateway.git
cd llm-privacy-gateway
uv sync --extra model --extra dev
cp .env.example .env
```

`.env`で少なくとも次の値を設定します。

```dotenv
PRIVACY_MODE=deny
PRIVACY_PSEUDONYM_KEY=<ランダムな長い値>
PRIVACY_GATEWAY_TOKEN=<localhostクライアント用トークン>
OPENAI_API_KEY=<OpenAI APIキー>
ANTHROPIC_API_KEY=<Anthropic APIキー>
```

起動時または最初の検査時に、公式チェックポイントが`~/.opf/privacy_filter`へ取得されます。
明示的なチェックポイントは`PRIVACY_CHECKPOINT`で指定できます。

```bash
uv run privacy-gateway serve
curl http://127.0.0.1:8787/health
```

ローカルプロファイルは`127.0.0.1`、`::1`、`localhost`以外へのbindを拒否します。

## Server / Cloudflare

サーバープロファイルでは、公開Edge、API、推論を分離します。Cloudflare Workerは認証、
レート制限、経路制限、ストリーミング中継だけを担当し、2.7GBのOPF重みとプロバイダー鍵は
保持しません。APIサービスがポリシーとプロバイダー鍵を持ち、非公開の推論サービスが
Privacy Filterだけを実行します。

構成、信頼境界、Docker Compose、Cloudflare Access/Tunnel、Workerの設定手順は
[`docs/server-architecture.md`](docs/server-architecture.md)を参照してください。
新規参画者向けのインタラクティブな全体図は
[`docs/architecture.html`](docs/architecture.html)をブラウザで開いて確認できます。

> [!IMPORTANT]
> サーバープロファイルではCloudflareがTLSを終端するため、フィルタ前の本文はCloudflare基盤を
> 通過します。「フィルタ前の平文を端末外へ出さない」ことが要件ならローカルプロファイルを使ってください。

## モード

| モード | 動作 |
|---|---|
| `audit` | 検出数のみ記録し、本文は変更せず転送 |
| `deny` | 1件でも検出したら上流へ送らずHTTP 422を返す |
| `redact` | PIIを安定した仮名へ置換。`secret`と`account_number`は拒否 |

`redact`では、例えば同じメールアドレスが常に
`[PRIVATE_EMAIL_12AB34CD]`のような同一の仮名になります。HMAC鍵がない第三者は元の値を
辞書照合しにくくなりますが、仮名化したコードがエージェントの編集結果に混ざる可能性があります。
コーディング用途では、まず`deny`から始めることを推奨します。

デフォルトの分類別ポリシーは次のとおりです。

| Privacy Filterラベル | `redact`モードでの動作 |
|---|---|
| `secret`, `account_number` | deny |
| `private_email`, `private_phone`, `private_address`, `private_person` | redact |
| `private_date`, `private_url` | audit |

## Codex

設定を生成します。

```bash
uv run privacy-gateway config codex
```

出力をユーザー設定の`~/.codex/config.toml`へマージします。

```toml
model_provider = "privacy_proxy"

[model_providers.privacy_proxy]
name = "Local Privacy Gateway"
base_url = "http://127.0.0.1:8787/openai/v1"
wire_api = "responses"
env_key = "PRIVACY_GATEWAY_TOKEN"
```

`PRIVACY_GATEWAY_TOKEN`は`.env`の`PRIVACY_GATEWAY_TOKEN`と同じ値をCodexプロセスへ設定します。
上流の`OPENAI_API_KEY`はゲートウェイだけが保持します。

## Claude Code

シェル設定を生成します。

```bash
uv run privacy-gateway config claude
```

生成される設定は次の形です。

```bash
export ANTHROPIC_BASE_URL="http://127.0.0.1:8787/anthropic"
export ANTHROPIC_AUTH_TOKEN="$PRIVACY_GATEWAY_TOKEN"
```

`/status`でAnthropic base URLを確認してください。ゲートウェイは`anthropic-version`、
`anthropic-beta`、Claude Codeのセッションヘッダーを透過します。

### Claude Code hooks

```bash
uv run privacy-gateway config claude-hooks
```

出力を`~/.claude/settings.json`の`hooks`へマージします。次の2境界をfail-closedで検査します。

- `UserPromptSubmit`: ユーザー入力をモデル処理前に検査
- `PostToolUse`: ファイル読み取りやコマンド結果を、次の推論へ入る前に検査

hooksは補助層です。HTTPフックの接続障害時に処理が継続する挙動を避けるため、command hookが
localhostの`/scan`を呼び、接続失敗時はexit code 2で停止します。全リクエストの最終防衛線は
APIゲートウェイです。

## Scan API

```bash
curl http://127.0.0.1:8787/scan \
  -H "Authorization: Bearer $PRIVACY_GATEWAY_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"text":"連絡先はalice@example.comです","mode":"redact"}'
```

レスポンスは位置、ラベル、仮名、分類別件数を返しますが、監査ログには生のテキストを残しません。

## 監査ログ

`PRIVACY_AUDIT_PATH=./audit.jsonl`を指定すると、次のメタデータだけを追記します。

- リクエストID、プロバイダー、エンドポイント
- モードと`forward` / `redact` / `deny`
- ラベル別件数、検査文字数、処理時間

プロンプト本文、検出された文字列、Authorizationヘッダーは保存しません。

## 日本語評価

`eval/japanese.jsonl`は架空の氏名、連絡先、住所、シークレットを含む合成データです。

```bash
uv run python scripts/evaluate.py
```

2026-08-12時点の公式チェックポイントによる初期値は
[`eval/baseline-opf-2026-08-12.json`](eval/baseline-opf-2026-08-12.json)に保存しています。
12件の小規模合成セットで、完全一致F1は0.75、ラベル一致かつspan重複を許容したF1は0.8333でした。
敬称を氏名spanへ含める境界差のほか、日本語住所のラベル違い、日本語形式の日付の見逃し、
commit hashの過剰検出がありました。本番導入前に対象リポジトリ由来の合成データを追加してください。

開発用の正規表現バックエンドでもパイプラインを確認できます。

```bash
PRIVACY_BACKEND=regex uv run privacy-gateway serve
uv run python scripts/evaluate.py --backend regex
```

正規表現バックエンドはテスト・診断専用であり、OpenAI Privacy Filterの代替ではありません。

## 開発

```bash
uv sync --extra dev
uv run ruff check .
uv run pytest
```

CIではモデル重みをダウンロードせず、検出器を差し替えてゲートウェイ、ポリシー、SSE中継、
認証、設定生成を検証します。公式モデルの精度は日本語評価スクリプトで別途測定します。

## 制約

- テキストのみが対象です。画像、音声、バイナリ添付は検査しません。
- ローカルプロファイルはクラウド実行環境から接続できません。サーバープロファイルを利用してください。
- API仕様に新しい本文形式が追加された場合は、文字列抽出の追随が必要です。
- Claude EnterpriseのInference hooksは公開HTTPSのallow/denyサーバー向けで、本プロジェクトの
  localhostゲートウェイとは別経路です。同じ判定エンジンを使うアダプターは将来追加できます。

## License

Apache-2.0。OpenAI Privacy Filter本体とモデルには、それぞれ配布元のライセンスが適用されます。
