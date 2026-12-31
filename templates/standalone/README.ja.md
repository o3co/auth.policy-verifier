# @o3co/auth-policy-verifier-standalone

最終更新: 2026-12-31

auth.policy-verifier のデプロイ可能なサーバーテンプレートです。このパッケージはコンポジションルートとして機能し、設定の読み込み・モジュールのロード・Express サーバーの起動を担います。`@o3co/create-auth-policy-verifier` によって生成されます。

## 責務と役割

**役割.** コンポジションルートであり、デプロイメントの出発点です。ライブラリではなく、
これを import するものはありません。`@o3co/create-auth-policy-verifier` が新しい
プロジェクトにコピーし、以後はオペレーターがそのコピーを所有・編集します。
ライブラリ群の上に位置し、`@o3co/auth.policy-verifier.server`（`createApp`、
`AppConfigSchema`、`builtinKeyResolversModule`）、`@o3co/auth.policy-verifier.builtins`
（`builtinCollectorsModule`）、`@o3co/auth.policy-verifier.core`（`Logger` 型）を使います。

**所有するもの** — デプロイメントごとに決まる選択:

- アプリに組み込むモジュール — [`src/main.mts`](src/main.mts)
- 設定の読み込み元と `{ENV}.conf` オーバーレイの重ね方 —
  [`src/configPath.ts`](src/configPath.ts)、[`src/loadConfig.ts`](src/loadConfig.ts)
  — および [`config/application.conf`](config/application.conf) の出荷時ポリシー
- 具体的なロガー（pino） — [`src/logger.ts`](src/logger.ts)
- プロセスのライフサイクル: drain の期限付きの SIGTERM 処理 —
  [`src/shutdown.ts`](src/shutdown.ts)
- パッケージング: `Dockerfile`、`docker-compose*.yml`、コンテナの healthcheck

**所有しないもの.** HTTP API、判定パイプライン、トークン検証、設定スキーマ（いずれも
`server`）、collector / rule / parser の実装（`builtins`）、`Module` 契約（`core`）。
これらはここではなく上流で変更します。

**別パッケージである理由.** 上記はすべてデプロイメントごとの判断なので、公開ライブラリ
から切り離し、オペレーターが書き換えることを前提としたツリーに置いています。
`"private": true` で、それ自体は公開されず、スキャフォルダー経由でのみ利用者に届きます。

## 使い方

```sh
pnpm install
OAUTH_JWT_SECRET=$(openssl rand -hex 32) \
  OAUTH_JWT_ISSUER=https://issuer.example.com \
  OAUTH_JWT_AUDIENCE=https://api.example.com \
  pnpm run start
```

`OAUTH_JWT_SECRET` はデコード後の長さで 32 バイト（256 ビット）以上を要求し、下回る値は起動時に拒否されます。[HS256 シークレットの強度](#hs256-シークレットの強度)を参照。

## 設定

設定は HOCON 形式で、次の順序で読み込まれます。

1. `config/application.conf` — ベース設定
2. `config/{ENV}.conf` — 現在の環境の overlay

`ENV = CONFIG_ENV || NODE_ENV || "development"` で決まります。overlay の値は
`application.conf` を上書きします。scaffold には `development.conf` と
`production.conf` が同梱されています。別の環境を追加する場合は
`config/staging.conf` のようにファイルを追加し、`CONFIG_ENV=staging` を設定してください。
`{ENV}.conf` が存在しない場合は起動時エラーになります。

ローダーは厳密で、寛容な読み手なら通してしまう次の 2 つを起動時に拒否します。

- **引用符の外にある `+`**（HOCON の予約文字）。`+` を含む値は引用符で囲んでください
  （タイムスタンプは常に引用符で囲むのが安全です）:
  `tokenType = "at+jwt"`、`expiresAt = "2026-09-01T09:00:00+09:00"`。
  環境変数から置換される値（`${?VAR}`）は解析されないので、`+` をそのまま
  含められます（base64 のシークレットなど）。
- **`__proto__`・`constructor`・`prototype` という名前のキー**（設定のどこにあっても）。
  `__proto__` キーは拒否しなければ解析後のオブジェクトから黙って抜け落ちます。
  残りの 2 つも同じ 1 つの規則として一緒に拒否されます。

個々の値は環境変数でも上書きできます。

| 変数 | デフォルト | 説明 |
|---|---|---|
| `HTTP_HOSTNAME` | `127.0.0.1` | バインドするホスト名。既定はループバック — [信頼境界](#信頼境界)を参照。コンテナでは `0.0.0.0` の指定が必要 |
| `HTTP_PORT` | `3000` | バインドするポート番号 |
| `HTTP_PATH_PREFIX` | `""` | URL パスプレフィックス |
| `HTTP_CALLER_AUTH_TOKEN` | （未設定） | 呼び出し元サービスが提示する共有資格情報。未設定の場合、ポートに到達できる任意の相手が判定を要求できる |
| `HTTP_CALLER_AUTH_HEADER` | `x-caller-token` | その資格情報を載せるヘッダ |
| `OAUTH_JWT_SECRET` | （必須） | HMAC-HS256 JWT 署名シークレット。デコード後 32 バイト以上 — [HS256 シークレットの強度](#hs256-シークレットの強度)を参照 |
| `OAUTH_JWT_SECRET_ENCODING` | `utf8` | `OAUTH_JWT_SECRET` を鍵バイトに読む方法: `utf8`（文字列自身のバイト）、`hex`、`base64`。発行側が同じ文字列を読む方法と一致させる — [HS256 シークレットの強度](#hs256-シークレットの強度)を参照 |
| `OAUTH_JWT_ISSUER` | （必須） | この deployment が受け入れる issuer — RFC 9068 §4 `iss` |
| `OAUTH_JWT_AUDIENCE` | （必須） | この resource server を指す audience — RFC 9068 §4 `aud` |
| `OAUTH_JWT_JWKS_URI` | — | RS256/ES256/ES384/EdDSA/ML-DSA の JWKS エンドポイント。`https://` 必須。平文 `http://` はループバックホスト（`localhost`, `127.0.0.0/8`, `[::1]`）のみ許可 |
| `OAUTH_JWT_JWKS_TIMEOUT_MS` | `5000` | JWKS 取得をこの時間で打ち切る |
| `OAUTH_JWT_JWKS_COOLDOWN_MS` | `30000` | JWKS 再取得の最小間隔 |
| `OAUTH_JWT_JWKS_CACHE_MAX_AGE_MS` | `600000` | 取得した JWKS をキャッシュから返す期間 |
| `OAUTH_JWT_TOKEN_TYPE` | `at+jwt` | 受け入れる `typ` ヘッダ。同じ鍵で署名された id/refresh/logout token を拒否する。`*` で pin しない（その場合 `audience` を OIDC client id にしてはいけない） |
| `OAUTH_JWT_AUDIENCE_CLAIM` | `aud` | audience を読む claim。`azp`（Clerk）、`client_id`（Cognito）。`aud` 以外を指定すると `aud` は一切見ない |
| `OAUTH_AUTHENTICATOR` | `jwt` | subject を確立する token authenticator。他の名前は `main.mts` で module が登録したものでなければならない |
| `OAUTH_JWT_MODE` | `verify` | `verify` はトークンを完全検証。明示的な `insecure-decode`（テスト専用）は署名検証なしでデコードする — `exp`/`nbf` は引き続き強制される |
| `RULE_ON_EMPTY_RULE_SET` | `deny` | 許可するルールが 1 つも集まらなかったときの決定（`deny` \| `allow`） |
| `VERIFY_MAX_BATCH_SIZE` | `50` | `POST /verify/batch` の件数上限 |
| `VERIFY_CREDENTIAL_TO_COLLECTORS` | `never` | `expose` は生の資格情報を `context.credential` として collector に渡す — subject として下流 API を呼ぶ collector のためだけの設定。既定では collector は検証済みクレームだけを扱う。資格情報はリプレイ可能であり、context がログに出ればそれが漏れる |
| `VERIFY_EVALUATION_IN_RESPONSE` | `omit` | `include` にすると、policy を背後に持つ各 Rule の `evaluation`（status、評価した policy revision（#244）、完了した answer ではそれを決めた policy（#199））を決定の response に載せる。どの revision が操作を許可したかを記録する呼び出し側サービス向け。`decision` ログイベントにはどちらの設定でも載る。受理される token の保持者全員に「policy set がいつ変わったか」「各 answer をどの policy が決めたか」を伝えることになるので、それが問題になる環境では `HTTP_CALLER_AUTH_TOKEN` と併用する |
| `LOG_LEVEL` | `info` | 出力する最低レベル: `trace`\|`debug`\|`info`\|`warn`\|`error`\|`fatal`\|`silent`。decision ログのスイッチも兼ねる — [可観測性](#可観測性)を参照 |

## HS256 シークレットの強度

`OAUTH_JWT_SECRET` は鍵素材として **32 バイト（256 ビット）以上**を持つ必要があります。足りない値は config パース時に拒否されるため、推測可能な鍵で稼働し続けるのではなく起動時に失敗します。

HS256 は対称鍵です。トークンを検証する値がそのままトークンを署名する値なので、推測された場合の被害は「発行済みトークンを読める」ことではなく「任意の subject のトークンを発行できる」ことです。RFC 7518 §3.2 はハッシュ出力幅以上の鍵を要求しており、auth.provider も同じ共有値に同じ下限を課しています。

```sh
OAUTH_JWT_SECRET=$(openssl rand -hex 32)      # 64 文字 / 32 バイト
OAUTH_JWT_SECRET=$(openssl rand -base64 32)   # 44 文字 / 32 バイト
```

判定は**デコード後**の素材に対して、もっとも小さく読める解釈で行います。攻撃者が実際に使えるのがその解釈だからです。

- `openssl rand -hex 16` は 32 *文字* だが 16 *バイト* しかない — 拒否。
- ランダムな英数字 32 文字は base64 本体として読めるため 24 バイト — 拒否。1 文字あたり 62 通りは約 5.95 ビットであり、8 ビットではない。
- 記号を含むパスフレーズは UTF-8 長で測られるため、32 文字なら通る。

同じ下限がローテーションブロックの `previousSecrets[].secret` 全件にも適用されます — 退役したシークレットも重複期間中は検証鍵であり、現行と同じようにトークンを発行できるからです。

`OAUTH_JWT_SECRET_ENCODING` は文字列を鍵バイトにどう読むかを決めます: `utf8`（既定、文字列自身のバイト）、`hex`（16 進の整数バイト列）、`base64`（パディング付き標準 base64）。指定した読み方に合わない値は起動時に拒否され、`hex` / `base64` では下限をデコード後のバイト列で判定します（`hex` では 16 進 64 文字が 32 バイト）。既定の `utf8` は上記の最小の妥当な解釈のままです。`previousSecrets[].secret` にも同じ指定が適用されます。

発行側も同じ読み方でなければなりません。auth.provider 0.18 は `keys.signing.secret` を `keys.signing.secret-encoding` の指定で読み、未設定なら 16 進の整数バイト列であれば hex、そうでなければ base64 として読みます。そのため同じ文字列で組み合わせるには両側で同じ encoding にします: こちらで `OAUTH_JWT_SECRET_ENCODING=hex`（または `base64`）にするか、provider 側を `secret-encoding = utf8` にします。食い違っても両側とも起動時エラーにならず、全トークンが `401` になります。

この検査で見えるのは長さだけです。40 文字の英文は 40 バイトと数えられますが実際の強度ははるかに低いので、値は必ずランダムに生成してください。

## 信頼境界

`/verify` は認可の判定結果を返すため、誰でも到達できるポートは decision oracle になります。subject トークンが示すのは判定の *対象* であって、`resource` / `action` / `context` を渡したのがどのサービスかではありません。

そのためテンプレートの既定 bind は **ループバック** です。これはサイドカー構成 — enforcement 層が同一ホストで動き、それ以外は接続できません。

別ホスト・別コンテナから到達させるのは明示的なオプトインで、次の 2 つが必要です。

```sh
HTTP_HOSTNAME=0.0.0.0             # そもそもポートに到達できるようにする
HTTP_CALLER_AUTH_TOKEN=<secret>   # そのうえで自分の enforcement 層にだけ応答させる
```

`docker-compose.yml` は既に `HTTP_HOSTNAME=0.0.0.0` を設定しています。コンテナ内でのループバックは「どこからも到達できない」ことを意味し、publish したポートが繋がらないためです。資格情報は `.env` に置いてください。

`HTTP_CALLER_AUTH_TOKEN` を設定すると、`/verify` と `/verify/batch` への全リクエストが `HTTP_CALLER_AUTH_HEADER`（既定 `x-caller-token`。subject トークンを載せる `Authorization` を避けているのは意図的）にその値をそのまま載せる必要があります。

```http
POST /verify HTTP/1.1
x-caller-token: <secret>
Authorization: Bearer <jwt>
```

それ以外は body のパースより前に `401 { "decision": "deny", "code": "caller_unauthenticated", "message": "Caller authentication failed" }` を返します。`GET /_healthcheck` は常に非ゲートなので、コンテナの healthcheck はそのまま動作します。

資格情報を未設定のままにする運用もサポートされており、ループバックであれば問題ありません。ループバック以外に bind した場合は起動時に `unauthenticated_non_loopback_bind` が warn で記録され、関係する 2 つの設定と何が晒されているかが示されます — 修正する価値があるのはこの組み合わせです。起動を拒否せず warn に留めているのは、ネットワーク側が正当な制御になっている場合があり、拒否すればアップグレード時に既存のコンテナデプロイをすべて壊すためです。

**このテンプレートは初期状態でまさにその組み合わせです。** `docker-compose.yml` が `HTTP_HOSTNAME=0.0.0.0` を設定する一方、`HTTP_CALLER_AUTH_TOKEN` はどこにも設定されていません。したがって publish したポートがホスト外から到達できる状態で `docker compose up` すると、未認証の判定エンドポイントが公開されます。ローカル開発では問題なく、だからこそ warn に留めています。実トラフィックを流す前に、次のいずれかを行ってください。

- **ポートをプライベートネットワークに置く。** セキュリティグループ、プライベートサブネット、Kubernetes の `NetworkPolicy` など、誰が接続してよいかを決める仕組みです。compose の `3000:3000` の publish はこれに該当しません — そのホストに到達できるすべてに到達を許します。
- **`.env` に `HTTP_CALLER_AUTH_TOKEN` を設定する。** ポートに到達できるだけでは判定を要求できなくなります。攻撃者が既にネットワーク境界の内側にいる場合でも有効なのは、2 つのうちこちらだけです。なお Go の enforcement 層（[protobuf.interceptors](https://github.com/o3co/protobuf.interceptors)）は v0.3.0 以降、`endpoint.WithO3coHeaders` でこのヘッダを送れます。それより前のバージョンで作られた呼び出し元にはネットワーク側の制御が必要です。
- **あるいは `HTTP_HOSTNAME` を外し、verifier をサイドカーとして動かす。** enforcement 層とネットワーク名前空間を共有すれば、ループバックで足ります。

`GET /metrics` も非ゲートです。理由と、ループバック以外に bind したときに何を意味するかは [`/metrics` への到達方法](#metrics-への到達方法)を参照してください。

## 可観測性

テンプレートは [pino](https://getpino.io) を使って stdout に NDJSON を出力し、`GET /metrics` で Prometheus メトリクスを提供します。どちらも既定で有効です。

### decision ログ

判定 1 件ごとに `decision` という名前の構造化イベントを `info` で 1 行出力します。

```json
{"level":30,"msg":"decision","requestId":"6f1c…","sub":"user-42","resource":"project:7","action":"read","decision":"deny","code":"invalid_scope","deniedBy":{"ruleType":"scope","refused":["invalid_scope"]},"durationMs":0.412}
```

| フィールド | 意味 |
|---|---|
| `sub` | 提示されたトークンの JWT `sub`。トークンが持たない場合は省略される |
| `resource` / `action` | 呼び出し元が送ったそのままの値 |
| `decision` | `allow` または `deny` |
| `code` | deny のみ — 呼び出し元がワイヤ上で受け取ったコードと同じ |
| `satisfiedBy` | allow のみ — 許可する各グループを満たしたルールの `{ruleType, code}`。`onEmptyRuleSet = "allow"` が通したときは空 |
| `deniedBy` | deny のみ — 最初に失敗したグループと、そこで拒否した全代替ルール |
| `requestId` | 呼び出し元が送った `x-request-id`（サーバーが受け入れる形のもの。[失敗イベント](#失敗イベント) を参照）。無い場合は省略される |
| `durationMs` | Collector パイプラインと evaluator に費やした時間。HTTP の往復時間ではない |

判定 1 件につき 1 行なので、N 件の `POST /verify/batch` は同一 `requestId` を持つ N 行を出力します。アラートとインデックスはイベント名に対して張り、メッセージ本文には張らないでください。

**スイッチは `LOG_LEVEL` です。** この行は `info` なので `warn` にすればストリームごと止まります。忘れるべき 2 つ目のフラグはありません。deny は decision point にとって障害ではなく *正常な* 結果なので、`warn` には送っていません。送ってしまえば任意の呼び出し元が warn レベルのノイズを製造でき、`warn` が「何かがおかしい」を意味しなくなります。アラートはメトリクスに、「なぜ」はログに求めてください。

**意図的に載せていないもの:**

- **生の bearer トークンと、`sub` を超えるクレーム集合。** トークンはメールアドレスやグループ所属など発行者が入れた任意の情報を運びますが、判定の説明にはどれも不要です。この記録は成功リクエストを含む全リクエストで書かれ、トークンとは影響範囲の異なるアグリゲータへ送られます。
- **呼び出し元の `context` オブジェクト。** 自由形式で collector にそのまま渡されるため、呼び出し側サービスのリクエストペイロードが行き着く場所そのものです。これを記録すると監査ストリームがそのペイロードの複製になります。
- **ルールの `message` 文字列。** 既に行に載っている resource と action から導かれる内容です。

### 失敗イベント

判定できなかった decision は `error`（level 50）でログに出て、その行はどの種類の失敗がどこで起きたかを示します。

```json
{"level":50,"msg":"verify_internal_error","endpoint":"/verify","requestId":"6f1c…","category":"collector_threw","collector":"attribute.collectors[1] (EntitlementStoreCollector)","err":{"type":"Error","message":"entitlement store is down","stack":"…"}}
```

| イベント | 応答 | `category` | 併せて示すもの |
|---|---|---|---|
| `collector_timeout` | `403 collector_timeout` | `collector_timeout` | `collector`: `VERIFY_COLLECTOR_TIMEOUT_MS` を超えたエントリ、または pipeline が `VERIFY_COLLECTOR_DEADLINE_MS` を超えた場合はリストそのもの（`attribute.collectors`） |
| `rule_timeout` | `403 rule_timeout` | `rule_timeout` | `rule`: `{ ruleType, code }` |
| `attribute_conflict` | `403 attribute_conflict` | `attribute_conflict` | —（2 つのコレクターが食い違った。どちらか一方だけの責任ではない） |
| `verify_internal_error` | `500 internal_error` | `collector_threw`、`rule_threw`、`body_rejected`、`internal` のいずれか | `collector_threw` なら `collector`、`rule_threw` なら `rule` |

| `category` | 何が失敗したか |
|---|---|
| `collector_timeout` | コレクターが予算を、または pipeline がデッドラインを超えた |
| `collector_threw` | コレクターが reject / throw した |
| `attribute_conflict` | 2 つの attribute コレクターが同じスカラーキーに異なる値を書いた |
| `rule_timeout` | 非同期ルールが予算を、またはルールフェーズがデッドラインを超えた |
| `rule_threw` | ルールの `verify` が throw した、`decide` が reject した、またはその `ruleType` のグループに絞るルールと許可するルールが混在した |
| `body_rejected` | JSON body parser が、deny エンベロープが 4xx に対応付けていない形で失敗した |
| `internal` | decision 自身の collect や評価から出てきたのではないもの — throw した resource parser や authenticator（何を throw したかによらず） |

この集合は閉じています: アラートとフィルタは `err.message` ではなく `category` の等値に対して張ってください。`collector` は `config/application.conf` の `attribute.collectors` / `rule.collectors` 内のエントリ位置とクラス名です。JWKS に到達できないことは category ではありません — 判定の前に `503 verification_unavailable` で応答され、`jwt_verification_unavailable` としてログに出ます（後述）。

サーバーがこれらの行に加えるものは、トークン・クレーム・`context` のいずれも含みません。collector はその decision についてコレクターのランナーが記録したもので、エラーから読んだ名前ではなく、何も記録されていないタイムアウトは `collector: "unattributed"` です。ルールの `ruleType` と `code` はルールコレクターがリクエストごとにルールを組み立てうるため、識別子の形（英字で始まり、英数字・`_`・`.`・`-` が続く 64 文字以内）の場合だけ載り、それ以外は `redacted` になります。リクエスト ID は検証済みです。`err` は throw されたエラーそのものですが、例外が 1 つあります: core が定義する 3 つの deny エラー（`CollectorTimeoutError`、`RuleTimeoutError`、`AttributeConflictError`）はメッセージと自身のフィールドにコレクター・ルール・属性キーを含むため、分類されたコレクターやルール、同じ識別子の形に制限した属性キー、ヘッダ行だけの stack で組み立て直したものを記録します。それ以外のエラーのメッセージは、その作者の責任です。

**リクエストの相関.** 呼び出し元が送った `x-request-id` は、`/verify` と `/verify/batch` が返すすべての応答 — allow、deny、拒否、`500` — にレスポンスヘッダとしてそのまま返され、これらの行と `decision` 行に `requestId` として載ります。これで deny を enforcement 側サービス自身のログと突き合わせられます。載せるのは `A-Z a-z 0-9 - _ . : + / = #` からなる 1〜128 文字の場合だけで、UUID、ULID、16 進や W3C のトレース ID、base64、[protobuf.interceptors](https://github.com/o3co/protobuf.interceptors) が採番する ID はすべて収まります。それ以外は送られなかったものとして扱い — 返さず、ログに出さず、コレクターにも渡しません — 呼び出し元が送らなかった場合にサーバーが採番することもありません。`HTTP_CALLER_AUTH_TOKEN` のゲートは decision エンドポイントより手前で応答するため、ID を返しません。

### メトリクス

`GET /metrics` は Prometheus text exposition format を返します。

| メトリクス | 種別 | ラベル | 何に答えるか |
|---|---|---|---|
| `auth_decisions_total` | counter | `decision` | allow/deny 比率。系列はちょうど 2 本 |
| `auth_denials_total` | counter | `code` | どのルールが deny しているか — ログ行の `deniedBy` の集計版 |
| `auth_decision_duration_seconds` | histogram | `decision` | パイプラインと evaluator に費やした時間 |
| `auth_collector_failures_total` | counter | `collector`, `category` | どのファクトソースがどう判定を失敗させているか — 失敗イベント行の `collector` フィールドの集計版。`category` は `collector_timeout` か `collector_threw` |
| `http_request_duration_seconds` | histogram | `method`, `route`, `status` | リクエストレート・エラーレート・レイテンシ（RED メソッド） |
| `auth_policy_verifier_*` | 各種 | — | Node プロセス既定メトリクス — event loop lag, heap, GC, handles |

`http_request_duration_seconds` は [auth.provider](https://github.com/o3co/auth.provider) と同じ名前・同じラベル集合なので、1 つの Prometheus job と 1 つのダッシュボード規約でスタックの両側を賄えます。

deny はエラーではないので、書く価値のあるアラートは deny の存在ではなく `rate(auth_decisions_total{decision="deny"}[5m]) / rate(auth_decisions_total[5m])` の *変化* に対するものです。

#### すべてのラベルは有界

有界でないラベルは値ごとに新しい時系列を作り出します。これは、監視すべき対象を監視する仕組みそのものをメトリクスエンドポイントが落とす典型的な経路です。以下のいずれも `/metrics` へのアクセスなしに到達できます。

- **`resource` と `action` はそもそもラベルにしていません。** これらはリクエストボディから直接来るもので、構造上有界ではありません（`project:1`, `project:2`, …）。代わりに decision ログ行に載せています — 高カーディナリティの事実にはそちらが適切な媒体です。`sub` も同じ理由で除外しています（ユーザーごとに 1 系列になる）。
- **`route`** は URL ではなく Express の route *パターン*で、マッチしなかったもの（ポートに到達できる何かからの 404 プローブ）はすべて `route="unmatched"` に潰れます。
- **`method`** はこのサービスが実際に処理できる 9 メソッドの allowlist で、それ以外は `method="other"` です。Node のパーサは llhttp が知る全メソッド（`PURGE`, `MKCOL`, `PROPFIND` など）をサーバーに渡すため、`req.method` はパスと同程度に呼び出し元の制御下にあります。
- **`code`** は deployment が設定したルールに由来するので運用者が有界にできます — ただし `code` は `Rule` インターフェースのフィールドであり、ルールはリクエストごとに構築されるため、カスタム rule collector が resource から code を導出するようになるまでは 1 回の編集です。異なる値 32 個で打ち止め、それ以降は `code="other"` に潰れます。`code="other"` が伸びていること自体が、リクエストごとに code を作っているルールがあるというシグナルです。
- **`collector`** は設定されたエントリ — コレクターのランナーが記録した `attribute.collectors` / `rule.collectors` 内の位置と識別子の形のクラス名 — または `collector="unattributed"` なので、設定によって有界です。コレクターが自分で作った `CollectorTimeoutError` で別の名前を名乗ることはできません。それでも念のため異なる値 32 個で打ち止め、それ以降は `collector="other"` に潰れます。**`category`** は閉じた列挙値です。

#### `/metrics` への到達方法

`/metrics` は `HTTP_CALLER_AUTH_TOKEN` で**ゲートしていません**。Prometheus の scrape config が持つのは `authorization` / `basic_auth` / `oauth2` であって任意ヘッダではないため、`x-caller-token` でゲートすると標準の scraper からは scrape 不能になり、その回避策は *判定* を認可する資格情報を監視システムに渡すことになってしまいます。このエンドポイントが公開するのは有界ラベル上のカウントとレイテンシだけで、subject も resource も action も、個々の判定に関する情報も含みません。

**代わりに境界となるのは bind アドレスで、既定はループバックです。** したがって scraper は同一ホスト側に置く必要があります。

- **Kubernetes** — 同一 Pod のコンテナはネットワーク名前空間を共有するので、同じ Pod 内の Prometheus サイドカー（または OTel collector）が bind を変えずに `http://127.0.0.1:3000/metrics` を scrape できます。既定をそのまま保てるのはこの形です。
- **docker compose** — `docker-compose.yml` は既に `HTTP_HOSTNAME=0.0.0.0` を設定しています（コンテナ内のループバックはどこからも到達できないため）。この場合ポートは compose ネットワーク上の任意のコンテナから到達可能で、`/metrics` も同様です。publish する外向きインターフェースには出さず（`ports:` ではなく `expose:`）、scraper を同じネットワークに置いてください。
- **それ以外のループバック以外 bind** — `/verify` 自体と同様に、ネットワーク層（NetworkPolicy、セキュリティグループ、ファイアウォール）でポートを制限してください。

サイドカー構成の scrape config 例:

```yaml
scrape_configs:
  - job_name: auth-policy-verifier
    static_configs:
      - targets: ["127.0.0.1:3000"]
```

`HTTP_PATH_PREFIX` は他のエンドポイントと同様にこのパスも動かします。`HTTP_PATH_PREFIX=/pdp` なら `/pdp/metrics` になり、scrape config の `metrics_path` も合わせる必要があります。

**まだ公開していないもの:** 依存先ごとの `up` ゲージ（auth.provider はバックエンドストア向けに持っています）。ここでの相当物は JWKS エンドポイントですが、サンプリング対象になる readiness probe のレジストリがありません。依存先の一覧を別途手で持つゲージは、auth.provider が probe をサンプリングすることで避けた drift そのものです。そのレジストリができるまで、JWKS 障害は `jwt_verification_unavailable` ログイベントとして見えます — アラートを張れるようにこれは `error` で出力されています。HTTP リクエストのヒストグラムにも `503` の応答として現れます。

## デフォルトコレクター

ここで問題になる一覧は 2 つあり、同じではありません。

**登録済み** — `builtinCollectorsModule`（`src/main.mts` で組み込み）が名前で
*利用可能にする* もの。登録だけでは何も起きず、`config/application.conf` が名前を
挙げたときに初めて使われます。このモジュールは attribute collector を 6 つ
（`PayloadScopeCollector`、`PayloadSubjectIdCollector`、`StaticPermissionCollector`、
`StaticRoleCollector`、`RequestContextAttributeCollector`、
`PayloadClaimAttributeCollector`）、rule collector を 2 つ
（`ResourceActionScopeRuleCollector`、`ResourceActionPermissionRuleCollector`）、
resource parser を 1 つ（`DotNotationResourceParser`）登録します。各エントリの設定を含む
正式な一覧は builtins の README —
[Attribute Collectors](../../packages/builtins/README.ja.md#attribute-collectors)、
[Rule Collectors](../../packages/builtins/README.ja.md#rule-collectors)、
[builtinCollectorsModule](../../packages/builtins/README.ja.md#builtincollectorsmodule)
— で、ソースは [`packages/builtins/src/module.mts`](../../packages/builtins/src/module.mts) です。

**既定の設定で有効なもの** — 出荷時の `config/application.conf` が実際に接続しているもの:

- `attribute.collectors`: `PayloadScopeCollector`（検証済みトークンのクレームから
  OAuth スコープ）と `PayloadSubjectIdCollector`（サブジェクト識別子）
- `rule.collectors`: `ResourceActionScopeRuleCollector` — トークンがスコープ
  `<action>:<resourceType>` を持つことを要求する
- `resource.parser`: `DotNotationResourceParser`

それ以外は登録済みだが無効です。特に `ResourceActionPermissionRuleCollector`
（パーミッション `<resource.raw>.perm:<action>` を要求する）は意図的に有効化していません
— 下記参照。

### 出荷時のポリシー

`config/application.conf` はトークンの `scope` クレームだけで認可します。つまり、
リクエスト対象の resource と action に対して `<action>:<resourceType>` を bearer
トークンが持っているときにちょうど許可されます。スコープを発行する IdP があれば
認可ストアを別途立てなくてもそのまま機能し、かつ fail-closed です — スコープを
持たないトークンや誤ったスコープは拒否され、許可するルールが 1 つも集まらなかった
リクエストも拒否されます（`rule.onEmptyRuleSet = "deny"`）。

ルールは種類ごとにグループ化され、**すべてのグループが通る必要があります**。
そのため、属性を供給する attribute collector なしに rule collector を有効化すると、
何をもってしても満たせないグループができ、トークンの内容によらず全リクエストを
拒否する verifier になります。`ResourceActionPermissionRuleCollector` が
「未設定」ではなく明示的に無効なのはこのためです — このルールは permissions/roles
属性を読みますが、出荷時の `attribute.collectors` はそれを生成しません。有効化する
ときは供給側と同じ編集でセットにしてください（デプロイ単位の固定リストなら
`StaticPermissionCollector`、サブジェクトごとに異なるなら独自の `AttributeCollector`）。
`application.conf` の該当コレクターの隣に具体例があります。

使用されるリソースパーサーは `DotNotationResourceParser` です。`segment *( "." segment )`
（`segment = type [ ":" id ]`）を受け付け、セグメントの type を `.` で結合して `resourceType` を導出します
— つまり `"project:1.member:2"` は type `project.member`、id `2` です。この文法から外れたリソース文字列
（`a..b` のような空セグメント、`a:1:2` のような 2 つ目の `:`、前後の空白）は `400 invalid_request` になります。
`resourceType` は scope ルールが認可する対象そのものなので、修復せず拒否します。

## カスタムモジュールの追加

`src/main.mts` を編集し、`createApp` に渡す `modules` 配列に独自モジュールを追加してください。

```ts
import { myModule } from "./my-module.mts";

const app = await createApp({
  pathResolver: import.meta.resolve,
  config,
  modules: [builtinCollectorsModule, builtinKeyResolversModule, myModule],
});
```

`builtinKeyResolversModule`（`@o3co/auth.policy-verifier.server` から import）は `HS256` / `RS256` / `ES256` / `ES384` / `EdDSA` / `ML-DSA-44` / `ML-DSA-65` / `ML-DSA-87` の JWT 鍵解決に必須です。

## npm スクリプト

| スクリプト | コマンド | 説明 |
|---|---|---|
| `build` | `tsc` | TypeScript を `dist/` にコンパイルする |
| `typecheck` | `tsc --noEmit -p tsconfig.typecheck.json` | 出力せずにソースとテストを型検査する |
| `start` | `node dist/main.mjs` | コンパイル済みサーバーを起動する |
| `debug` | `NODE_OPTIONS='--conditions=development' tsx watch src/main.mts` | ホットリロードで開発サーバーを起動する |
| `test` | `vitest run` | `src/__tests__` のテンプレートのテストを実行する |

## Docker

イメージをビルドしてコンテナを起動する:

```sh
make build
docker run \
  -p 3000:3000 \
  -e HTTP_HOSTNAME=0.0.0.0 \
  -e HTTP_CALLER_AUTH_TOKEN=<secret> \
  -e OAUTH_JWT_SECRET=$(openssl rand -hex 32) \
  -e OAUTH_JWT_ISSUER=https://issuer.example.com \
  -e OAUTH_JWT_AUDIENCE=https://api.example.com \
  auth-policy-verifier
```

最初の 2 つは [信頼境界](#信頼境界) で述べた opt-in の組で、ポートを公開する
こと自体が両方を必要にします:

- `HTTP_HOSTNAME=0.0.0.0` — 設定は既定で loopback に bind しますが、コンテナ内
  での loopback は「どこからも到達できない」を意味し、公開したポートは決して
  繋がらないため。
- `HTTP_CALLER_AUTH_TOKEN` — 同じ設定によって `/verify` がポートに到達できる
  すべてのものから届く状態になり、`/verify` は認可判断を返すため。省略して
  よいのは、ホストの外から公開ポートに到達できない場合だけです。

Docker Compose でローカル開発する場合:

```sh
make dev
```

`docker-compose.yml` は `HTTP_HOSTNAME=0.0.0.0` を自身で設定し、任意の `.env`
を読み込みます。資格情報は供給**しません** — `HTTP_CALLER_AUTH_TOKEN` はその
`.env` に置いてください。

### プロセス外の Cedar: `--profile cedar`

[Cedar](../../packages/cedar/README.md) のポリシーをプロセス外で評価するデプロイは、
アプリの隣でエージェントを起動します:

```sh
echo "CEDAR_AUTHENTICATION=$(openssl rand -hex 32)" >> .env
docker compose --profile cedar up --build
```

`CEDAR_AUTHENTICATION` は必須です: エージェントはこれをトークンとして起動され、
アプリはすべての呼び出しでこれを送ります。認証されていないエージェントは、
到達できる何者にもポリシーセットの差し替えを許してしまうからです。未設定の
ままだとエージェントはすべての呼び出しを拒否し、verifier は起動時にこれを
設定するよう伝えます。profile を付けない素の `docker compose up` では不要です。

`cedar-engine` サービスはアプリコンテナとネットワーク名前空間を共有するので、
verifier の `http` engine は `http://127.0.0.1:8180` でそれを見つけます — engine
には既定のアドレスがないため、これは compose ファイルがアプリに設定する
`CEDAR_ENDPOINT` です。verifier は起動時に `config/policies` をそこへ push し、
このコンテナの組の外からは誰も到達できません。この profile は、アプリが
`cedarPolicyModule` を組み込むまで何もしません。パッケージ・モジュール・config
エントリについては cedar の README を、どういうときにこの形が in-process の形に
勝るかについてはその sizing 表を参照してください。

### `pnpm-lock.yaml` はビルド入力

同じソースからの 2 回のビルドが 2 つの異なるイメージを生まないようにするのが
`pnpm install --frozen-lockfile` です。そのため `Dockerfile` は
`pnpm-lock.yaml` を COPY し、無ければビルドは失敗します。
`create-auth-policy-verifier` が scaffold 時に生成するので、コミットして
ください。無い場合（オフラインでの scaffold、または `--no-lockfile`）は
`pnpm install` を一度実行してその結果をコミットします。

したがって依存更新は lockfile の変更です: `pnpm update` → commit → 再ビルド。
ベースイメージは例外です: `FROM` 行は Node.js の minor 系列を指す
（`node:<major>.<minor>-alpine`）ので、`make build` と同じく `--pull` を付けた
再ビルドはその系列の最新 patch（セキュリティ修正を含む）を取り込みます。
Alpine の修正がこのタグに入るのは Alpine が公開したより後になるので、runtime 段は
`apk upgrade` を実行し、Alpine のリポジトリにある現在のパッケージを取り込みます。
キャッシュされた層は以前のビルドのパッケージのままになるので、`make build` は
この段を `--no-cache-filter=runtime` でビルドします。別の minor に移るのは
`FROM` 行を意図的に書き換える変更です。

### apk 以外のパッケージマネージャーを持たない

runtime 段は `tini` の下で `node dist/main.mjs` を動かし、パッケージマネージャーは
実行しません。そのため土台が持つものを取り除きます: npm と npx（corepack の
インストールで npm が残したキャッシュも）、corepack と `corepack enable` が
`PATH` に置いた `pnpm`・`pnpx`・`yarn`・`yarnpkg` の shim、Node イメージの yarn
（あれば）です。したがって `docker exec <container> npm …` は失敗し、イメージの
ファイルシステムを読むスキャナーはそれらが同梱するパッケージを見つけません。
ファイルは runtime 段が積み重なる下の層に残るので、すべての層を読むスキャナーは
なお挙げます。`test` 段と `develop` 段は pnpm を持ちます。

### HEALTHCHECK が報告するもの

コンテナの healthcheck は `127.0.0.1` ではなく、**コンテナ自身の到達可能
アドレス**を probe します。これは意図的です。loopback に対する probe は、
サーバーが loopback に bind していて誰も到達できない状態でも成功してしまい —
外から見れば死んでいるコンテナを「healthy」と報告します。実際に到達可能な
アドレスを叩けば呼び出し元と同じ問いになるため、`HTTP_HOSTNAME=0.0.0.0` の
付け忘れは隠れずに `unhealthy` として現れます。

probe が叩くのは `GET /_healthcheck` で、スタックの全コンポーネントが応答する
liveness パスです。以前このイメージが probe していた `GET /healthcheck` は互換
alias として残しているので、そのパスのままの probe 設定でも動き続けます。
どちらも `http.callerAuth` でゲートされないので、probe に資格情報は不要です。
`HTTP_PATH_PREFIX` と `HTTP_PORT` には追従します。

例外は 1 つ、呼び出し元と network namespace を共有する sidecar 構成です。
そこでは loopback bind が正しく、到達可能アドレスでは何も listen していま
せん。そのサービスでは `healthcheck:` を override してください。

## 関連

- [`@o3co/auth.policy-verifier.server`](../../packages/server) — Express アプリファクトリと設定スキーマ
- [`@o3co/auth.policy-verifier.builtins`](../../packages/builtins) — 組み込みコレクター実装
- [`@o3co/create-auth-policy-verifier`](../../create-app) — このテンプレートを生成する CLI スキャフォルダー
