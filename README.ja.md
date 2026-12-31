# auth.policy-verifier

最終更新: 2026-12-31

[![CI](https://github.com/o3co/auth.policy-verifier/actions/workflows/ci.yml/badge.svg)](https://github.com/o3co/auth.policy-verifier/actions/workflows/ci.yml)
[![npm](https://img.shields.io/npm/v/@o3co/auth.policy-verifier.core)](https://www.npmjs.com/package/@o3co/auth.policy-verifier.core)
[![codecov](https://codecov.io/gh/o3co/auth.policy-verifier/graph/badge.svg)](https://codecov.io/gh/o3co/auth.policy-verifier)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue)](LICENSE)

> このリポジトリは、[auth](https://github.com/o3co/auth) スタックの 3 層責務分離（[認証・トークン発行](https://github.com/o3co/auth.provider) / 認可判定 / [認可実施](https://github.com/o3co/protobuf.interceptors)）のうち **認可判定** を担当します。

マイクロサービス認可のための属性ベースアクセス制御 (ABAC) エンジン。JWT + リソース + アクションを受け取り、Collector 駆動のルールを評価して allow/deny を返す。ポリシー DSL 不要 — 認可ロジックは TypeScript で組み立てる。

- OPA や Cedar にドロップイン置き換え可能 — [protobuf.interceptors](https://github.com/o3co/protobuf.interceptors) は共通の `VerifierEndpoint` インターフェース経由で本サービス、OPA、Cedar Agent のいずれにもルーティング可能
- HTTP サイドカーとして動作 — エンジンの差し替えはコード変更ではなく設定変更で完了
- JWT 検証アルゴリズム設定可能 — HS256, RS256, ES256, ES384, EdDSA, ML-DSA。JWKS または公開鍵直接指定に対応。

## 責務と役割

**役割.** [auth](https://github.com/o3co/auth) スタックにおける認可の *判定* 点です。
呼び出し側のサービス — 典型的には認可実施層
（[protobuf.interceptors](https://github.com/o3co/protobuf.interceptors)）— が、
サブジェクトのトークンと、これから操作しようとしている `resource`・`action`・任意の
`context` を送り、構造化された `reason` 付きの `allow` / `deny` を受け取ります。

**所有するもの:**

- 設定された token authenticator（`oauth.authenticator`）によるサブジェクトの認証。
  組み込みのものは bearer JWT を検証し（署名、`iss`、`aud`、`typ`、`exp` / `iat`）、
  鍵と issuer はデプロイメントの設定に従う。モジュールは別の authenticator
  （introspection、IdP SDK、ゲートウェイの attestation など）を登録できる
- 判定に必要な事実の収集（attribute collector）と適用するルールの収集（rule collector）、
  およびその評価 — ルールグループ内は OR、グループ間は AND、fail-closed
- `POST /verify` と `POST /verify/batch` のワイヤ契約、および各応答を事後に説明可能に
  する decision ログとメトリクス

**所有しないもの:**

- トークン発行 — トークンを発行するのは [auth.provider](https://github.com/o3co/auth.provider)
  （またはデプロイメントの IdP）で、このリポジトリは渡されたものを認証するだけ
- 認可の実施 — 応答に従って呼び出しを拒否するのは呼び出し側の仕事
- 操作の意味づけ — ある呼び出しをどの `resource` / `action` に対応づけ、`context` に
  何を入れるかは呼び出し側が決める
- ポリシーやパーミッションのストア — 事実は collector から来る。パーミッションを
  自前のストアに持つデプロイメントは、それを読む collector を書く

**別サービスである理由.** 判定は差し替え可能な部品です。認可実施層は共通の
`VerifierEndpoint` 経由で到達するため、呼び出し側に手を入れずに OPA や Cedar Agent に
置き換えられます。

## 仕組み

```text
POST /verify
Authorization: Bearer <jwt>
{"resource": "project:1", "action": "read"}

  ┌──────────────────────────────────────────────────┐
  │                  /verify ハンドラ                  │
  │                                                   │
  │  1. body 検証 (上限・文法・未知キー)               │
  │                                                   │
  │  2. JWT 検証 (共有シークレットまたは公開鍵)       │
  │                                                   │
  │  3. AttributeCollectors (並列)                    │
  │     ├─ PayloadScopeCollector → JWT からスコープ   │
  │     ├─ PayloadSubjectIdCollector → サブジェクトID  │
  │     └─ (カスタム Collector...)                    │
  │                                                   │
  │  4. RuleCollectors (並列)                         │
  │     ├─ ResourceActionScopeRuleCollector            │
  │     │   → HasScope("read:project")                │
  │     └─ (カスタム RuleCollector...)                │
  │                                                   │
  │  5. 評価                                          │
  │     ルールグループ内は OR、グループ間は AND          │
  │     全グループを評価 → 構造化 reason                │
  │                                                   │
  │  → 200 {"decision": "allow",  "reason": {...}}    │
  │  → 403 {"decision":"deny","code":…,"reason":{…}} │
  └──────────────────────────────────────────────────┘

POST /verify/batch — 同じ契約で、1 往復に N 件の decision
{"decisions": [{"resource": "project:1", "action": "read"}, …]}
  → 200 {"decisions": [{…}, …]}   (順序は保持。全部 deny でも 200)
```

ステップ 1 はステップ 2 の **前** に走る。不正な body は資格情報の有無にかかわらず
`400 invalid_request` であり、body で拒否されたリクエストでは Collector は 1 つも動かない。
その順序の理由と、匿名の呼び出し元が何を知り得るかは [リクエストの上限](#リクエストの上限) を参照。
上図のステータス・コード・レスポンスキーを含む wire 契約全体は
[`tests/integration/src/conformance/`](tests/integration/src/conformance/) が固定しており、
そのフィクスチャは JSON なので enforcement 層は同じ表に対して実装できる。

## 特徴

- **Collector パターン** — 属性とルールはコンポーザブルな Collector で収集。静的なポリシーファイルではない。任意の属性ソース（DB, 外部 API, JWT クレーム）向けにカスタム Collector を追加可能。
- **boolean ではなく decision 契約** — リクエストは `(subject, resource, action, context)`、応答は各ルールグループとその結果を並べた構造化 `reason` を必ず伴う。「なぜ deny されたか」をパイプラインの再実行なしに答えられる。`POST /verify/batch` は複数リソースを 1 往復で判定する。
- **JWT 検証アルゴリズム設定可能** — HS256（共有シークレット）、RS256/ES256/ES384/EdDSA/ML-DSA（JWKS URI または公開鍵直接指定）。設定は `oauth.jwt` 配下にあり、[auth.provider](https://github.com/o3co/auth.provider) と意図的に対称 — この namespace が verifier 上で何を意味するかは[設定](#設定)を参照。
- **RFC 9068 §4 のトークン検証** — 署名だけでなく `iss` / `aud` / `typ` ヘッダも検証する。同じ鍵で署名された `id_token` / refresh token / logout token や、他サービス向けに発行されたトークンは拒否される。`mode = "verify"`（デフォルト）のとき `issuer` と `audience` は必須。
- **トークン寿命の上限** — `exp` と `iat` は「あれば検証する」ではなく**必須**。さらに `maxTokenAgeSeconds` が、発行者がどれだけ先の `exp` を付けたかに関わらず「発行からどれだけ経ったトークンまで受け入れるか」の上限を課す。`exp` を持たずに発行（あるいは偽造）されたトークンは、永久に有効ではなく拒否される。`clockToleranceSeconds`（デフォルト 0、上限 300）はクロックずれの許容幅。これらはすべて `insecure-decode` モードでも同じく適用されるので、2 つのモードが同一トークンについて食い違うことはない。
- **JWKS サポート** — `jwksUri` を auth.provider の `https://.../.well-known/jwks.json` に向ければ鍵ローテーションに自動対応。エンドポイントは TLS 必須（ローカル開発向けにループバックのみ例外）。取得はタイムアウト / クールダウン / キャッシュ期間で必ず上限が付き、プロバイダー障害が判定パスを止めない。
- **本番で答えられる** — 判定 1 件ごとに構造化された `decision` イベント（subject / resource / action / 決め手になったルール / request id / レイテンシ）を出力し、allow/deny カウンタを持つ Prometheus `/metrics` を提供する。メトリクスのラベルはすべて有界であり、bearer トークン・`sub` を超えるクレーム集合・呼び出し元の `context` はログに載らない。[可観測性](#可観測性)を参照。
- **プラグイン可能なアーキテクチャ** — Module システムでカスタム Collector、ルール、リソースパーサーをファクトリ経由で登録。
- **DSL ロックインなし** — 認可ロジックは TypeScript。DSL は一切必須ではない。Cedar は「オプションの同居言語」として利用できる（[`packages/cedar`](packages/cedar/)）: 本物の Cedar evaluator が 1 ルールグループとして動き、Collector が集めた事実を entity store の構築・同期なしで判定する — in-process なら [`packages/cedar-wasm`](packages/cedar-wasm/)、out-of-process なら同じ port 越しに cedar-agent へ — deployment ごとの依存関係の選択で、実測の sizing 表は `packages/cedar` にある。どちらの言語を選んでも topology には縛られない — 同じ `.cedar` ファイルは後から埋め込み evaluator にも、（1 ファイル 1 policy の配置なら）Cedar Agent にも無変更でロードでき、[protobuf.interceptors](https://github.com/o3co/protobuf.interceptors) 経由で共通 `VerifierEndpoint` の背後をまるごと OPA / Cedar に差し替える道も残る。どちらの evaluator も Cedar 自身と同じ答えを返すことは、フィクスチャのコーパスで公式の `cedar` CLI に対して実測している（[`cedar-cli-equivalence.test.mts`](tests/integration/src/cedar-cli-equivalence.test.mts)、#198、#284）: in-process のものは pin した Cedar の CLI と、out-of-process のものは本物の cedar-agent を相手に、その agent が動かす Cedar の CLI と突き合わせる。

## いつ選ぶか

- ポリシーを書くのは開発者で、DSL を学習したくない → **これ**
- Cedar の言語は使いたいが entity store を構築・同期したくない → **これ + [`packages/cedar`](packages/cedar/)**。規模が超えたら（階層探索・entity store が必要になったら）同じ `.cedar` ファイルを無変更でフル Cedar 構成へ移せる
- ポリシーを非開発者が編集する、またはポリシー全面の形式検証が必要 → **[Cedar](https://www.cedarpolicy.com/)**
- 組織全体のポリシー基盤として広範な built-in operator 群が必要 → **[OPA](https://www.openpolicyagent.org/)**

## Quick Start

```bash
npx @o3co/create-auth-policy-verifier my-policy-verifier
cd my-policy-verifier
pnpm install
OAUTH_JWT_SECRET=$(openssl rand -hex 32) \
  OAUTH_JWT_ISSUER=https://issuer.example.com \
  OAUTH_JWT_AUDIENCE=https://api.example.com \
  pnpm start
```

HS256 シークレットは鍵素材として **32 バイト（256 ビット）以上**を要求し、これを下回ると起動を拒否する — 詳細は [HS256 シークレットのローテーション](#hs256-シークレットのローテーション)。auth.provider が署名に使うのと同じ値を設定し、両者がその文字列をどう読むかを揃えること — [シークレット文字列の読み方](#シークレット文字列の読み方)。

```bash
curl -X POST http://localhost:3000/verify \
  -H "Authorization: Bearer <jwt>" \
  -H "Content-Type: application/json" \
  -d '{"resource": "project:1", "action": "read"}'
```

```json
{
  "subject": "user-1",
  "resource": "project:1",
  "action": "read",
  "decision": "allow",
  "reason": {
    "groups": [
      {
        "ruleType": "scope",
        "passed": true,
        "evaluated": [{ "code": "invalid_scope", "message": "…", "passed": true }],
        "satisfiedBy": { "code": "invalid_scope", "message": "…", "passed": true }
      }
    ]
  }
}
```

リスト絞り込みはリソースごとではなく 1 往復で済む:

```bash
curl -X POST http://localhost:3000/verify/batch \
  -H "Authorization: Bearer <jwt>" \
  -H "Content-Type: application/json" \
  -d '{"decisions": [
        {"resource": "project:1", "action": "read"},
        {"resource": "project:2", "action": "read"}
      ]}'
```

```json
{"decisions": [{ "resource": "project:1", "decision": "allow", "…": "…" }]}
```

## アーキテクチャ

```text
templates/standalone ─→ server ───→ core
                     ├─→ builtins ─→ core
                     └─→ core
cedar-wasm ─→ cedar ─→ core            (オプション。コンポジションが選んで組み込む)
create-app  ── templates/standalone をコピーする。どのパッケージも import しない
```

- **core** — 型定義、`evaluate()`、`AttributePipeline`、`RulePipeline`、Module 基盤。ランタイム依存なし。エンジン中立な入力: core が受け取るのは `(subject, resource, action, requestContext)` で、`subject` は属性バッグ — core は JWT を一切知らない。デフォルト server が検証済み JWT クレームからバッグを組み立てる。このマッピングが server の境界に置かれていることが、エンジン差し替え可能性の担保。
- **builtins** — 組み込み Collector (scope, permission, role, subject ID)、ルール (HasScope, HasPermission, 属性比較ルール)、DotNotation リソースパーサー。server に依存しない。カスタム Rule / Collector の書き方は [`docs/extending.ja.md`](docs/extending.ja.md) を参照。
- **server** — Express HTTP サーバー、`createApp()`、`POST /verify` ルート、JWT 鍵解決、設定スキーマ。builtins に依存しない。
- **cedar** — オプションの Cedar ポリシー評価（1 ルールグループとして）。`CedarEngine` port の背後で評価し、cedar-agent と通信するプロセス外の `http` engine も同梱する。依存は core のみ。
- **cedar-wasm** — in-process の Cedar engine（`@cedar-policy/cedar-wasm`）。import すると cedar の port の背後に登録される。
- **standalone** — コンポジションルート: HOCON 設定読み込み、モジュール選択、サーバー起動。
- **create-app** — `templates/standalone` を新しいプロジェクトにコピーする `npx` スキャフォルダー。

### パッケージマップ

各パッケージが独立したパッケージである理由 — それぞれが保っている境界:

| パッケージ | 役割 | 分離の理由 |
| --- | --- | --- |
| core | 他のすべてのパッケージが土台にする契約と評価器 | ランタイム依存ゼロ。collector・rule・engine が Express や JWT、メトリクスのライブラリを引き込まずに依存できる |
| builtins | 既製の collector、rule、リソースパーサー | 差し替え可能: 依存は core のみで、server は依存しない（テスト用の devDependency のみ）。デプロイメントは外すことも自前のものに替えることもできる |
| server | HTTP とトークンの境界: `createApp`、ルート、JWT 検証、設定スキーマ、メトリクス | `express`・`jose`・`prom-client`・`zod` を持ち込む唯一のライブラリパッケージ。ここに閉じ込めることで core をエンジン中立に保つ |
| cedar | `CedarEngine` port の背後の、オプションのルールグループとしての Cedar | オプトイン: デプロイメントが import しない限り Cedar は何も読み込まれず、その語彙は core に入らない |
| cedar-wasm | in-process の Cedar 評価器 | どの評価器を使うかは依存関係の選択。約 12 MB の wasm モジュールのコストは import したデプロイメントだけが払う |
| templates/standalone | コンポジションルートであり、デプロイメントの出発点 | デプロイメントごとの選択（モジュール、設定、ロガー、shutdown、Docker）を持つ。private で、import されるのではなくコピーされる |
| create-app | スキャフォルダー CLI | `bin` を持つ単独パッケージとして公開され `npx` で実行できる。テンプレートの複製を同梱する |

## パッケージ構成

| パッケージ | npm | 説明 |
| --- | --- | --- |
| [`packages/core`](packages/core/) | `@o3co/auth.policy-verifier.core` | 型定義、evaluate、パイプライン、Module 基盤 |
| [`packages/builtins`](packages/builtins/) | `@o3co/auth.policy-verifier.builtins` | 組み込み Collector、ルール、リソースパーサー |
| [`packages/cedar`](packages/cedar/) | `@o3co/auth.policy-verifier.cedar` | オプションの Cedar ポリシー評価（policy set ごとに 1 ルールグループ）。`CedarEngine` port の背後で評価し、evaluator 自体は持たない |
| [`packages/cedar-wasm`](packages/cedar-wasm/) | `@o3co/auth.policy-verifier.cedar-wasm` | in-process の Cedar engine（`@cedar-policy/cedar-wasm`）。import するだけで登録される |
| [`packages/server`](packages/server/) | `@o3co/auth.policy-verifier.server` | Express サーバー、`createApp`、`POST /verify`、JWT 鍵リゾルバ |
| [`templates/standalone`](templates/standalone/) | — | デプロイ可能なサーバーテンプレート (コンポジションルート) |
| [`create-app`](create-app/) | `@o3co/create-auth-policy-verifier` | CLI スキャフォルダー |

各パッケージの README がそのパッケージの役割と境界を述べています。パッケージの内部は、
次のページがディレクトリ単位でソースを案内します — 変更するディレクトリのものを
読んでください（いずれも英語）:

- [`packages/core/src/README.md`](packages/core/src/README.md) — エンジンのコア
- [`packages/builtins/src/collectors/README.md`](packages/builtins/src/collectors/README.md) — 組み込み attribute collector
- [`packages/builtins/src/rules/README.md`](packages/builtins/src/rules/README.md) — 組み込みルールと rule collector
- [`packages/server/src/README.md`](packages/server/src/README.md) — server のソース構成
- [`packages/server/src/decision/README.md`](packages/server/src/decision/README.md) — リクエストごとの判定パイプライン
- [`packages/server/src/routes/README.md`](packages/server/src/routes/README.md) — HTTP ルート
- [`packages/cedar/src/README.md`](packages/cedar/src/README.md) — Cedar の port、engine、module

## 評価ロジック

ルールは `ruleType`（例: "scope", "permission"）でグループ化:

- **グループ内:** OR — 1つでも通ればそのグループは通過
- **グループ間:** AND — 全グループが通過する必要あり

最初に失敗したグループ以降も含め、**全グループを評価する**。決定には各グループの通過可否と、
そのグループで実際に走ったルールを評価順に並べた `evaluated` を持つ `reason` が付く。
通過グループは最初に通ったルールで評価を打ち切り、そのルールを `satisfiedBy` として明示する。
失敗グループは全代替ルールを走らせている。途中で打ち切ると「残りのグループも失敗したのか」に
答えられず、それこそが deny の説明が存在する理由だからである。ルールは契約上 attributes の純関数なので
全部走らせても安全。deny の `code` / `message` は従来どおり最初に失敗したグループから取る。


ルールが 1 つも集まらなかった場合 → **deny**。どのルールも適用されなかったリクエストは「認可されていない」ので、
`no_applicable_rule` で拒否する (OPA / OpenFGA / Cedar の implicit deny と同じ挙動)。
`rule.onEmptyRuleSet = "allow"` を明示するとこの既定を opt-out して fail-open にできるが、認可を別レイヤで
担保している場合に限る。RuleCollector が 1 つも設定されていない場合は起動時に失敗する。
`restricts` の付いたルールは、ほかのルールが許すものを絞るだけで、それ自体は認可にならない。絞るルールしか集まらないリクエストも同じく拒否され、`"allow"` のときはそれらに従う。

### 組み込みルール

| ルール | 生成元 | マッチ条件 |
| --- | --- | --- |
| `HasScope("read:project")` | `ResourceActionScopeRuleCollector` | JWT の `scope` クレームに `read:project` が含まれる |
| `HasPermission("project:1.perm:read")` | `ResourceActionPermissionRuleCollector` | ユーザーの permissions/roles にマッチするパターンが含まれる（`*` ワイルドカード対応） |

RuleCollector だけではポリシーになりません。ルールグループは AND で評価されるため、
属性を供給する AttributeCollector なしに有効化すると、何をもってしても満たせない
グループができ、全リクエストを拒否する verifier になります。
`ResourceActionPermissionRuleCollector` は `permissions` / `roles` を書く
コレクターと同じ編集でセットにしてください。

### 組み込み AttributeCollector

| Collector | 読む | 書く |
| --- | --- | --- |
| `PayloadScopeCollector` | JWT `scope` クレーム | `scopes` |
| `PayloadSubjectIdCollector` | JWT `sub` クレーム | `userId` |
| `StaticPermissionCollector` / `StaticRoleCollector` | config の定数 | `permissions` / `roles` |
| `RequestContextAttributeCollector` | リクエスト `context` の宣言済みフィールド | 運用者が決めたキー |
| `PayloadClaimAttributeCollector` | 検証済み subject の宣言済みクレーム（`o.rol`、`https://example.com/roles`、…） | 運用者が決めたキー、または core の 5 キー |

## 外部 IdP のトークンを受け入れる

組み込みの bearer-JWT 経路は、[auth.provider](https://github.com/o3co/auth.provider) が発行する形の RFC 9068 — `iss`、`aud`、`at+jwt` ヘッダ — に固定されており、外部 IdP の多くはそのいずれかから外れています。よくある形は 2 つのノブでカスタム authenticator なしに扱えます。扱えない場合は authenticator を登録してください（[docs/extending.ja.md — token authenticator の書き方](docs/extending.ja.md#token-authenticator-の書き方) を参照）。

| IdP のトークン | 何が違うか | `oauth.jwt` |
| --- | --- | --- |
| Clerk のセッショントークン | `aud` がない。アプリは `azp` で束縛される。`typ: JWT` | `algorithm = RS256`, `jwksUri = https://<frontend-api>/.well-known/jwks.json`, `issuer = https://<frontend-api>`, `audienceClaim = "azp"`, `audience = "https://app.example"`, `tokenType = "JWT"` |
| Okta のカスタム authorization server | `typ` が `JWT`。scope は `scp` 配列 | `algorithm = RS256`, `jwksUri = https://<org>.okta.com/oauth2/<as>/v1/keys`, `issuer` / `audience` はサーバー側の設定どおり, `tokenType = "JWT"`。scope は `scp` 配列で届く: `PayloadScopeCollector { claim = "scp" }` と `ResourceActionScopeRuleCollector { claim = "scp" }`（下記の collector を参照） |
| Cognito のアクセストークン | `typ` ヘッダがない。アプリは `aud` ではなく `client_id` で束縛される | `algorithm = RS256`, `jwksUri = https://cognito-idp.<region>.amazonaws.com/<pool>/.well-known/jwks.json`, `audienceClaim = "client_id"`, `audience = "<app client id>"`, `tokenType = "*"` |

署名が検証できたら、次は Rule が読むものを collector が見つけられなければなりません。builtins が読むのは `scope`（スペース区切りの文字列）、`sub`、そしてクライアントを示す `client_id` と `azp`（両方あるときは一致する場合のみ）ですが、外部 IdP は scope や role を別の場所に置きます:

```hocon
attribute {
  collectors = [
    { collector = "PayloadScopeCollector", claim = "scp" }          # Okta: scope は `scp` 配列
    { collector = "PayloadSubjectIdCollector" }
    { collector = "PayloadClaimAttributeCollector"
      attributes = [
        { from = "o.rol", to = "roles", type = "string[]" }         # Clerk: org のロール
        { from = "https://example.com/roles", to = "roles", type = "string[]" }  # Auth0: 名前空間付きクレーム
      ] }
  ]
}
rule {
  collectors = [ { collector = "ResourceActionScopeRuleCollector", claim = "scp" } ]
}
```

`PayloadScopeCollector` と `ResourceActionScopeRuleCollector` の `claim` は同じ値にしてください: `scopeless = "skip"` の下で食い違うと、scope を持っているトークンを scopeless として扱い、scope ルールを落としてしまいます。

`audienceClaim` は audience の検査を指定したクレームへ移すだけで、検査をなくすことはありません。`audience` も必須のままなので、別のアプリ向けに発行されたトークンは引き続き拒否されます。押さえるべき点は 3 つです:

- **`audienceClaim` を `aud` 以外にすると、`aud` は一切参照されません。** `aud` が別のリソースサーバーを指すトークンでも、指定したクレームが一致すれば通ります — `azp` が指すのは*クライアント*であり、1 つのフロントエンドが話すバックエンドはすべてそれを共有します。`aud` を発行しない issuer（Clerk のセッショントークン、Cognito のアクセストークン）に限って使ってください。`aud` を発行する issuer — Okta、Auth0、`aud` を設定する Clerk の JWT テンプレート — では既定のままにし、`audience` を自分の API 識別子に pin してください。
- **`tokenType = "*"` はちょうど `*` でなければなりません**（`application/*` はその文字列そのものを pin し、あらゆるトークンを拒否します）。`typ` を pin しないと、同じ鍵で署名されたアクセストークンと id_token / logout token を区別するものが何もなくなるため、**`audience` を OIDC の client id にしてはいけません** — その client 向けの id_token が条件を満たしてしまいます。別の API 識別子を使うか、id_token が持たない `audienceClaim` を使ってください（Cognito の id_token が持つのは `client_id` ではなく `aud` です）。
- **束縛・マッピングするのは、IdP が自身の登録データや管理データから埋めるクレームだけにしてください。** ユーザーが書き込めるクレームは、署名されていても信頼できるものではありません: Clerk の `unsafe_metadata` や Auth0 の `user_metadata` はユーザーが編集でき、そこから発行されたクレームは `audienceClaim` にも `PayloadClaimAttributeCollector` のマッピングにも届いてはなりません。

不透明トークン — Okta の org authorization server、`audience` なしの Auth0 — はそもそもローカルで検証できず、introspection authenticator が必要です。

## 設定

`oauth` namespace（env prefix `OAUTH_JWT_*`）は本モジュールの credential 層 — rule が走る前に verifier が subject を認証する方法 — である。verifier は OAuth flow を実装しない。この名前は所有の主張ではなくマッピングであり、キーは [auth.provider](https://github.com/o3co/auth.provider) の `oauth { jwt { … } }` と意図的に対称にしてある。1 つのデプロイが token 境界の両側を 1 つの語彙で扱えるようにするためだ。境界の claim レベルの半面は umbrella の [claims-contract](https://github.com/o3co/auth/blob/develop/docs/claims-contract.ja.md) に規定されており、ここにあるキーは鍵配布の半面である。

HOCON 設定 + 環境変数オーバーライド:

```hocon
http {
  port = 3000
  port = ${?HTTP_PORT}
}

oauth {
  # subject を確立する token authenticator。"jwt"（デフォルト）は下のブロックで
  # 設定する組み込みの bearer-JWT 経路。それ以外の名前はモジュールが登録したもので
  # なければならない — docs/extending.ja.md の「token authenticator の書き方」を参照。
  # 別の名前にする場合 `jwt` は省略すること — その authenticator の鍵は専用の
  # サブブロック（oauth.<name> { … }）に置く。
  authenticator = "jwt"
  authenticator = ${?OAUTH_AUTHENTICATOR}
  jwt {
    algorithm = "HS256"           # HS256 | RS256 | ES256 | ES384 | EdDSA |
                                  # ML-DSA-44 | ML-DSA-65 | ML-DSA-87
    algorithm = ${?OAUTH_JWT_ALGORITHM}

    # ---- HS256 専用。以下 2 グループのどちらか一方だけを使うこと。 --------
    secret = ${?OAUTH_JWT_SECRET}            # デコード後 32 バイト以上 — `openssl rand -hex 32`
    secretEncoding = ${?OAUTH_JWT_SECRET_ENCODING} # secret を鍵バイトに読む方法: utf8（既定）| hex | base64
    kid = ${?OAUTH_JWT_KID}                  # 上の secret に名前を付ける。未設定ならトークンヘッダを参照しない
    # previousSecrets — 重複期間中の旧シークレット、最大 3 件。ここにあえて
    # 書いていない: このキーは RS256/ES256/ES384/EdDSA/ML-DSA では（空リストであっても）
    # 起動時に拒否されるため、どのアルゴリズムでもコピーされうるスニペットに
    # 置いてはならない。HS256 のときだけ追加すること:
    #   previousSecrets = [
    #     { kid = "v0", secret = ${?OAUTH_JWT_PREVIOUS_SECRET}, expiresAt = "2026-09-01T00:00:00Z" }
    #   ]

    # ---- RS256 / ES256 / ES384 / EdDSA / ML-DSA 専用 -----------------------------
    jwksUri = ${?OAUTH_JWT_JWKS_URI}         # https 必須、例: https://auth-provider/.well-known/jwks.json
    jwksTimeoutMs = 5000                     # JWKS 取得の上限 — 打ち切り時間
    jwksCooldownMs = 30000                   # 再取得の最小間隔
    jwksCacheMaxAgeMs = 600000               # 取得済み JWKS のキャッシュ期間
    publicKey = ${?OAUTH_JWT_PUBLIC_KEY}     # PEM 文字列
    publicKeyPath = ${?OAUTH_JWT_PUBLIC_KEY_PATH}  # またはファイルパス

    # ---- 全アルゴリズム共通 ----------------------------------------------
    issuer = ${?OAUTH_JWT_ISSUER}           # mode = "verify" のとき必須 — RFC 9068 §4 iss
    audience = ${?OAUTH_JWT_AUDIENCE}       # mode = "verify" のとき必須 — RFC 9068 §4 aud
    tokenType = "at+jwt"                     # 受け入れる typ ヘッダ
    tokenType = ${?OAUTH_JWT_TOKEN_TYPE}
    # `tokenType = "*"` は何も pin しない — typ が何でも、無くてもよい。typ ヘッダを持たないトークンを発行する issuer 向け
    audienceClaim = "aud"                    # audience を読むクレーム: "azp"（Clerk）、"client_id"（Cognito）
    audienceClaim = ${?OAUTH_JWT_AUDIENCE_CLAIM}
    maxTokenAgeSeconds = 86400               # now - iat の上限。設定により iat が必須になる
    clockToleranceSeconds = 0                # クロックずれ許容幅 0–300。provider に合わせるなら 60
    mode = "verify"                          # "verify"（デフォルト）| "insecure-decode"（テスト専用）
    mode = ${?OAUTH_JWT_MODE}
  }
}

attribute {
  collectors = [
    { collector = "PayloadScopeCollector" }
    { collector = "PayloadSubjectIdCollector" }
    # リクエストボディの `context` から宣言済みフィールドだけを属性に昇格させる。
    # 宣言していないフィールドは昇格されず、宣言した型に合わない値は捨てられる。
    { collector = "RequestContextAttributeCollector"
      attributes = [
        { from = "tenant.id", to = "tenantId" }
        { from = "groups", type = "string[]" }
      ] }
  ]
}

rule {
  onEmptyRuleSet = "deny"       # deny | allow — 許可するルールが集まらなかったときの決定
  onEmptyRuleSet = ${?RULE_ON_EMPTY_RULE_SET}
  collectors = [
    { collector = "ResourceActionScopeRuleCollector" }
  ]
}

resource {
  parser = DotNotationResourceParser
}

verify {
  maxBatchSize = 50             # POST /verify/batch の件数上限
  maxBatchSize = ${?VERIFY_MAX_BATCH_SIZE}
  maxBodyBytes = 65536          # JSON ボディの上限。超過は 413 payload_too_large
  maxBodyBytes = ${?VERIFY_MAX_BODY_BYTES}
  maxResourceLength = 512       # `resource` の文字数
  maxResourceLength = ${?VERIFY_MAX_RESOURCE_LENGTH}
  maxActionLength = 64          # `action` の文字数
  maxActionLength = ${?VERIFY_MAX_ACTION_LENGTH}
  maxContextEntries = 64        # `context` 全体のプロパティ数 + 配列要素数（深さを問わず）
  maxContextEntries = ${?VERIFY_MAX_CONTEXT_ENTRIES}
  maxContextValueLength = 1024  # `context` 内の文字列の文字数（キー名を含む）
  maxContextValueLength = ${?VERIFY_MAX_CONTEXT_VALUE_LENGTH}

  # 各決定で 2 つの pipeline が走らせる collector fan-out の上限 (#115)。
  # いずれかを超えた決定は deny になる — 部分的な結果は決して返さない。
  # 下記「コレクターのデッドライン」を参照。
  collectorTimeoutMs   = 2000   # コレクター 1 本あたりの予算
  collectorTimeoutMs   = ${?VERIFY_COLLECTOR_TIMEOUT_MS}
  collectorDeadlineMs  = 5000   # pipeline 単位の fan-out 全体
  collectorDeadlineMs  = ${?VERIFY_COLLECTOR_DEADLINE_MS}
  collectorConcurrency = 8      # 同時に走らせるコレクター数
  collectorConcurrency = ${?VERIFY_COLLECTOR_CONCURRENCY}

  # 非同期 Rule（プロセス外のポリシーエンジン、#225）の上限。両方の collect の後に
  # 走る。超過した決定は rule_timeout で deny になる。下記「Rule のデッドライン」を参照。
  ruleTimeoutMs        = 2000   # 非同期 Rule 1 つあたりの予算
  ruleTimeoutMs        = ${?VERIFY_RULE_TIMEOUT_MS}
  evaluateDeadlineMs   = 5000   # 1 決定の非同期 Rule すべての合計
  evaluateDeadlineMs   = ${?VERIFY_EVALUATE_DEADLINE_MS}

  batchConcurrency     = 8      # バッチのうち同時に決定する entry 数 (#183)
  batchConcurrency     = ${?VERIFY_BATCH_CONCURRENCY}

  # 決定の RESPONSE に、policy を背後に持つ各 Rule の evaluation（status、評価した
  # policy revision (#244)、完了した answer ではそれを決めた policy (#199)）を
  # 載せるかどうか。`decision` ログイベントには常に載る。
  # 下記「どの policy revision が決めたかを記録する」を参照。
  evaluationInResponse = "omit" # または "include"
  evaluationInResponse = ${?VERIFY_EVALUATION_IN_RESPONSE}
}
```

### リクエストの上限

呼び出し側が決める入力はすべて上限を持ち、その上限が上のノブです。`maxBodyBytes` は外枠 —
`express.json()` の limit で、Express の暗黙の 100 KB デフォルトより小さい — であり、大きなバッチでは
これが最初に効きます。フィールドごとの上限が縛るのは *1 件* であって N 件の合計ではないためです。
`maxContextEntries` は `context` ツリー全体のプロパティと配列要素をすべて数えるので、ネストは禁止では
なく上限が付きます (`RequestContextAttributeCollector` は `tenant.id` のようなドットパスを読みます)。
ネスト 1 段につき最低 1 エントリを消費するため、これは深さの上限にもなります。

明示しておくべき拒否が 3 つあります:

- **`resource` / `action` の空白は trim せず拒否** — リソース文法がすでに適用している方針を、`action` と
  独自パーサーを登録したデプロイにも広げたものです。どちらも発行者が grant した
  `{action}:{resourceType}` scope に連結され、RFC 6749 §3.3 では空白が scope 値の区切り文字です。
- **未知のプロパティは拒否** — `{"resource": "project:1", "action": "read", "subject": "admin"}` は、
  `subject` を黙って無視した決定ではなく `400 invalid_request` になります。subject は検証済みトークン
  由来であってボディ由来ではなく、拒否することが呼び出し側にそれを伝える唯一の手段です。
- **トークン検証より先にボディを検証** するため、トークンの有無にかかわらず不正なボディは `400` です。
  ボディの検査は上の上限で有界ですが、トークン検証はネットワークに到達しうる側です。したがって匿名の
  呼び出し側もボディが正しい形かどうかは知ることになります。それすら開示できないデプロイのゲートが
  `http.callerAuth` です。

パーサー自身が拒否したボディも、他と同じ deny エンベロープで答えます。Express の HTML
エラーページに落ちることはありません:

```json
{"decision": "deny", "code": "invalid_request", "message": "Request body is not valid JSON"}
```

不正な JSON は `400`、`maxBodyBytes` 超過は `413 payload_too_large`、読めない Content-Type /
charset は `415 unsupported_media_type` です。上の例はレスポンスボディそのもので、この 1 行が
`README.md` / `README.ja.md` / `CHANGELOG.md` に現れ、かつエンドポイントが実際に返す内容へ
parse されることを `verifyInputValidation.test.mts` が検証しています。3 か所のコピーがコードから
も互いからも drift しないのはそのためです。

### コレクターのデッドライン

Attribute / Rule コレクターはデータベースや HTTP API を呼ぶ層であり、つまり停止しうる層です。fan-out は 3 つの上限で守られており、既定で有効です — 何も設定していない deployment にも適用されます:

| 設定キー | 既定値 | 何を制限するか |
| --- | --- | --- |
| `verify.collectorTimeoutMs` | `2000` | コレクター 1 本の所要時間。予算はそのコレクターが**開始した時点**から数えるので、同時実行上限による順番待ちで消費されることはない |
| `verify.collectorDeadlineMs` | `5000` | pipeline 単位の fan-out 全体の所要時間。個々の予算は超えていないのに合計では超えている、というケースを捕える |
| `verify.collectorConcurrency` | `8` | 1 決定・1 pipeline あたりの同時実行数。現実的なコレクター構成より大きいので通常は何も変わらず、依存先が遅くなって処理が積み上がり始めたときだけ効く |
| `verify.batchConcurrency` | `8` | 1 バッチのうち同時に決定する entry 数 (#183)。上の 3 つの上限は decision 単位なので、バッチとの積を抑えるのがこの knob。fan-out の天井よりバッチ全体の所要時間を優先したい deployment が引き上げる |

各コレクターには `CollectorContext.signal` で `AbortSignal` が渡されます。そのコレクターの予算切れ、pipeline のデッドライン超過、兄弟コレクターの失敗による決定の中止、呼び出し側の切断のいずれでも abort します。コレクターが待つ相手にそのまま渡してください — `fetch(url, { signal: context.signal })` — そうすれば外向きの処理も実際に取り消されます。

**上限を超えた決定は deny です。** `403` と `code: "collector_timeout"`、`reason.groups` は空で応答し、詳細は呼び出し側ではなく `collector_timeout` ログ行に出ます — この行はコレクターを名指しし、`auth_collector_failures_total` に計上されます（[失敗イベント](#失敗イベント) を参照）。意図的に `5xx` にはせず、「時間内に集まったぶんで判定する」こともしません — ルールが少ないことは**ポリシーが弱いこと**であり、1 つも無ければ `rule.onEmptyRuleSet = "allow"` の deployment では **allow** になるからです。そのため評価器には到達させません。バッチでは上限は決定単位なので、1 エントリの超過はそのエントリだけを deny にし、残りは通常どおり判定されます。

### Rule のデッドライン

非同期 Rule（`AsyncRule`、#225）はプロセス外のポリシーエンジンに問い合わせるため、評価にも fan-out と同じ 2 種類の上限があります:

| 設定キー | 既定値 | 何を制限するか |
| --- | --- | --- |
| `verify.ruleTimeoutMs` | `2000` | 非同期 Rule 1 つが応答までに使える時間 |
| `verify.evaluateDeadlineMs` | `5000` | 1 決定の非同期 Rule すべてが合計で使える時間。Rule グループは順に実行されるため、Rule 単位の予算ではフェーズ全体を抑えられない。Rule は 2 つのうち先に尽きる方のもとで走り、フェーズが尽きた後はどの Rule も開始しない |

超過すると `403`、`code: "rule_timeout"` で deny になります。同期 Rule は I/O をしないので時間制限を受けません。呼び出し側が接続を閉じたときにも、Rule の signal は abort します。

### リソース文字列形式 (DotNotation)

```text
"project:1"               → resourceType: "project",         resourceId: "1"
"project:1.member:2"      → resourceType: "project.member",  resourceId: "2"
"project:1.member"        → resourceType: "project.member",  resourceId: undefined
"project_member:2"        → resourceType: "project_member",  resourceId: "2"
```

文法は `segment *( "." segment )`、`segment = type [ ":" id ]` で、type / id は RFC 6749 `NQCHAR` から
`.` と `:` を除いた文字（空白・`"`・`\`・`.`・`:` を除く印字可能 ASCII）の 1 文字以上です。
`resourceType` はセグメントの type を `.` で結合したもの — 区切り文字を保持するため、ネストした type `a.b` と
`a_b` という名前のフラットな type は区別されたままになります。

それ以外は修復せず `400 invalid_request` で拒否します: 空セグメント (`a..b`)、セグメント内の 2 つ目の `:`
(`a:1:2` を `a:1` に切り詰めない)、前後および内部の空白 (`  a:1  ` を trim しない)。`resourceType` は
scope ルールが使う認可の名前空間なので、不正な入力を推測して補完するパーサーは、別のリソース向けに
発行された grant を呼び出し側に与えてしまいます。

## auth.provider との接続

auth.provider が書き、この verifier が読む claim と、それぞれの側での意味 — claim レベルの契約 — は umbrella の [docs/claims-contract.ja.md](https://github.com/o3co/auth/blob/develop/docs/claims-contract.ja.md) に規定されている。本節はその鍵配布の半面を扱う。

auth.provider が非対称 JWT 署名 (RS256/ES256/EdDSA) を使う場合、policy-verifier の `jwksUri` をプロバイダーの JWKS エンドポイントに向ける:

```hocon
oauth.jwt {
  algorithm = "RS256"
  jwksUri = "https://auth-provider:3000/.well-known/jwks.json"
}
```

jose の `createRemoteJWKSet` により公開鍵を自動取得・キャッシュする。取得は `jwksTimeoutMs` / `jwksCooldownMs` / `jwksCacheMaxAgeMs` で上限が付く。

**トークンに必要な鍵がキャッシュになく取得もできない場合、そのトークンには `401 invalid_token` ではなく `503 verification_unavailable` で応答する。** 鍵がまだキャッシュにあるトークンは、キャッシュした鍵セットが `jwksCacheMaxAgeMs`（既定 10 分）を過ぎるまで障害中も検証できる。それを過ぎると、取得が成功するまで、JWKS による鍵解決まで到達したトークンはすべて `503` になる（壊れた JWT や許可外の `alg` など、その前に拒否されるトークンは引き続き `401 invalid_token`）。取得の失敗やタイムアウト、エンドポイントが JWKS でないものを返したこと、そのほかトークン自体とは関係のない失敗は、いずれも verifier がトークンの良し悪しを判断できなかったことを意味する。`invalid_token` を返すと、クライアントは問題のないかもしれないトークンを捨てて、たいていは停止しているそのプロバイダーに再ログインしようとする。そこで enforcement 層には別のコードを返し、「検証できなかった」として応答できるようにする。どちらの場合も許可はしない。取得できた鍵セットにトークンの `kid` に一致する鍵がない場合は応答が得られているので、再取得のクールダウン中はそのトークンは `401 invalid_token` である。クールダウンを過ぎると未知の `kid` で鍵セットを取得し直し、その取得に失敗すれば `503` になる。`503` は `jwt_verification_unavailable`（error）、`401` は `jwt_token_rejected`（warn）としてログに出す。

**JWKS URI は `https://` 必須。** そのエンドポイントが返す鍵はすべてこの deployment が受け入れるトークンを検証できる — つまりエンドポイントの同一性がトラストアンカーそのものであり、それを確立するのが TLS である。平文であれば経路上の第三者（あるいは DNS 応答を握る者）が自分の署名鍵を差し込み、検証を通るトークンを発行できる。平文 `http://` はループバックホスト（`localhost`, `127.0.0.0/8`, `[::1]`）に限って許可する — そこには攻撃者が座れる経路が存在しないためで、ローカル開発とテストのための例外である。コンテナ名や DNS 名で到達するサービス（`http://auth-provider:3000`）はループバックでは**ない**ので config パース時に拒否される。プロバイダーの前段に TLS 終端を置くか、`publicKey` / `publicKeyPath` で公開鍵を直接渡すこと。

HS256 の場合は両サービスで同じシークレットを共有:

```hocon
oauth.jwt {
  algorithm = "HS256"
  secret = ${OAUTH_JWT_SECRET}
}
```

**HS256 シークレットは鍵素材として 32 バイト（256 ビット）以上を持つこと。** 足りない値は最初のリクエストではなく起動時に拒否される。HS256 は対称鍵であり、トークンを検証する値がトークンを署名する値そのものなので、推測されることは読み取りではなく「任意の subject のトークンを発行できる」ことを意味する。RFC 7518 §3.2 はハッシュ出力幅以上の鍵を要求しており、auth.provider も同じ値に同じ下限を課している。

生成は `openssl rand -hex 32`（または `openssl rand -base64 32`）。判定は**デコード後**の素材に対して、もっとも小さく読める解釈で行う:

| 値 | 読み取り結果 | 判定 |
| --- | --- | --- |
| `openssl rand -hex 32` — 16 進 64 文字 | 32 バイト | 通る |
| `openssl rand -hex 16` — 16 進 32 文字 | 16 バイト | 拒否 |
| `openssl rand -base64 32` — 43 文字 + `=` | 32 バイト | 通る |
| ランダムな英数字 32 文字 | 24 バイト（base64 本体として読める） | 拒否 |
| 記号を含む 32 文字のパスフレーズ | 32 バイト | 通る |

見えるのは長さだけで、40 文字の英文は 40 バイトと数えられるが実際の強度ははるかに低い。シークレットは必ずランダムに生成すること。この検査は下限であって審査ではない。

下限は `secret` と下記 `previousSecrets` の全エントリに 1 つのルールとして適用される — 退役したシークレットも重複期間中は検証鍵であり、現行と同じようにトークンを発行できるからである。

### シークレット文字列の読み方

`oauth.jwt.secretEncoding`（`OAUTH_JWT_SECRET_ENCODING`）は、設定した各シークレット文字列を HMAC の鍵バイトにどう読むかを指定する。`secret` と全ての `previousSecrets[].secret` に適用される。下表の 3 つ以外の値は、アルゴリズムやモードに関係なく起動を拒否する — 書き損じが既定値として読まれることはない。

| `secretEncoding` | 鍵バイト | 起動を拒否する場合 |
| --- | --- | --- |
| `utf8`（既定） | 文字列自身の UTF-8 バイト | なし。これまでの全リリースが適用してきた読み方 |
| `hex` | 16 進で綴られたバイト | 値が 16 進の整数バイト列でない |
| `base64` | 標準 base64 で綴られたバイト | 値がパディング付きの標準 base64 でない |

32 バイトの下限はそのバイト列に対して判定される（`hex` では 16 進 64 文字が 32 バイト）。既定の `utf8` では上記の判定のまま。

両サービスは共有する文字列から同じ鍵バイトを導く必要がある。auth.provider（0.18 以降）は `keys.signing.secret` を `keys.signing.secret-encoding` の指定（`hex` / `base64` / `utf8`）で読み、未設定なら 16 進の整数バイト列であれば hex、そうでなければ base64 として読む。この verifier の既定は `utf8` なので、同じ文字列で組み合わせるには両側で同じ encoding にする: こちらで `secretEncoding = "hex"` または `"base64"` にするか、provider 側を `secret-encoding = utf8` にする。食い違っても両側とも起動時エラーにならず、全トークンが `401` になる。

### HS256 シークレットのローテーション

共有シークレットが 1 つしかない状態では、無停止でシークレットを変更する方法が存在しない。auth.provider が新しい値で署名を始めた瞬間、すでに発行済みのトークンは両サービスを同時に再起動し終えるまですべてここで弾かれる。`previousSecrets` はその同時再起動を不要にする重複期間であり、auth.provider がローテーションに使うのと同じ `kid` + `secret` + `expiresAt` の形なので、同じ 1 組の値を両側で動かすだけで済む。

1. 新しいシークレットを生成する: `openssl rand -hex 32`。
2. **まず verifier。** 旧シークレットを current に残したまま、*新しい* シークレットを previousSecrets に追加して再起動する。verifier は両方を受理する状態になるが、provider が発行するトークンは何も変わらない。

   ```hocon
   oauth.jwt {
     algorithm = "HS256"
     kid = "v0"                 # provider がまだ署名に使っているシークレット
     secret = ${OAUTH_JWT_SECRET}
     previousSecrets = [{
       kid = "v1"               # 切り替え前に先回りして受理する新シークレット
       secret = ${OAUTH_JWT_NEXT_SECRET}
       expiresAt = "2026-09-01T00:00:00Z"
     }]
   }
   ```

3. **次に provider。** 新しい `kid`/`secret` に移し、旧ペアを provider 側の `previousSecrets` に入れて再起動する。以降トークンは新シークレットで署名されて届き、verifier はすでにそれを受理できる。
4. **再び verifier。** 役割を入れ替える: 新シークレットを `kid`/`secret` にし、旧シークレットを `previousSecrets` に移して `expiresAt` にアクセストークンの TTL + バッファを設定する（auth.provider は 1 時間トークンを発行する）。再起動する。
5. その時刻を過ぎれば旧シークレットは自動的に検証に使われなくなる — 再起動は不要。エントリの削除は都合の良いときで良い。

補足:

- フィールド名は auth.provider のものだが、verifier 側では「current 以外に受理するシークレットすべて」を意味する。手順 2 で *これから来る* シークレットを先にここへ置くのはそのためで、verifier は切り替えを両側から跨ぐ必要があり、それを可能にするのがこのリストである。
- `expiresAt` はリクエストごとに評価されるため、重複期間は再起動なしに閉じる。重複期間中の旧シークレットは、それを持つ者にとって依然としてトークンを**発行**できる鍵なので、期間はトークンの寿命程度にすること（四半期単位にしない）。
- `kid` は任意であり、未設定なら従来どおり — 1 つのシークレットがすべてを検証し、トークンヘッダは読まれない。設定すると（`previousSecrets` を使うなら必須）ヘッダの照合が始まり、未設定の `kid` を持つトークンは拒否される。
- `kid` を**持たない**トークンも受理される: 設定済みのシークレット（current + previous）を順に試す。1 シークレットあたり署名検証 1 回のコストがかかるため、`previousSecrets` は **3** 件に制限されている。
- このリストは HS256 専用であり、**RS256/ES256/ES384/EdDSA/ML-DSA では空の `previousSecrets = []` も拒否される** — 判定はキーの有無であって中身の件数ではない。これらのアルゴリズムは `jwksUri` の JWKS 経由でローテーションし（発行者が公開している鍵がすべて載っている）、このブロックは何も設定しないため、設定ファイルでも `createApp` に渡す設定オブジェクトでも、黙って無視せず起動時に拒否する。設定を非対称アルゴリズムに切り替えるときは消し忘れないこと。
- `kid` は例外で、実質 HS256 専用だが非対称アルゴリズムでは *受理された上で無視される*（これらは取得した JWKS に対して `kid` を照合する）。非対称構成の起動を壊すことはない。

## 可観測性

「なぜこのリクエストは deny されたのか」に自分の出力から答えられない認可サービスは、自分が中心にいる障害の最中に診断不能になります。以下の 2 つは `createApp` で既定有効です。運用向けの詳細はデプロイ用テンプレートの [README](templates/standalone/README.ja.md#可観測性) にあります。

### decision ログ

判定 1 件ごとに `decision` という構造化イベントを `info` で 1 行:

```json
{"msg":"decision","requestId":"6f1c…","sub":"user-42","resource":"project:7","action":"read","decision":"deny","code":"invalid_scope","deniedBy":{"ruleType":"scope","refused":["invalid_scope"]},"durationMs":0.412}
```

allow のときは `deniedBy` の代わりに `satisfiedBy` が入り、許可する各グループを満たしたルールを示します。絞るグループは allow を絞っただけで何も許可していないので含まれず、`rule.onEmptyRuleSet = "allow"` が通した allow では空のリストになります。N 件の `POST /verify/batch` は同一 `requestId` を持つ N 行を出力します。`durationMs` はパイプラインと evaluator に費やした時間であり、HTTP の往復時間ではありません。

Rule が answer の背後にある evaluation を報告する場合（#244。`packages/cedar` は報告します）、この行には `evaluations` も入ります。報告した Rule ごとに 1 件、評価順です: `{"ruleType":"cedar","code":"cedar_deny","passed":false,"evaluation":{"status":"completed","revision":"sha256:9f2c…","determiningPolicies":["30-forbid-contractors"]}}`（完了した Cedar の answer は、それを決めた policy を挙げます。#199）。`passed` があるのは group が OR だからです。forbid した Rule の後に permit した Rule が続くと allow になり、行には両方が並びますが、前者は *拒否した* revision です。[どの policy revision が決めたかを記録する](#どの-policy-revision-が決めたかを記録する) を参照してください。policy を背後に持つ Rule が無いデプロイでは、行はこれまでと同じです。

スイッチは `logging.level`（`LOG_LEVEL`）です — この行は `info` なので `warn` にすればストリームごと止まり、2 つ目のフラグはありません。deny は decision point にとって障害ではなく正常な結果なので `warn` には送っていません。送れば任意の呼び出し元が warn レベルのノイズを製造できてしまいます。アラートはメトリクスに、「なぜ」はログに求めてください。

**決してログに載らないもの:** 生の bearer トークン、`sub` を超えるクレーム集合、そして呼び出し元の `context` オブジェクト — 自由形式で collector にそのまま渡されるため、呼び出し側サービスのリクエストペイロードが行き着く場所そのものです。

### 失敗イベント

判定できなかった decision は `error` でログに出て、その行はどの種類の失敗がどこで起きたかを示します (#200):

```json
{"msg":"verify_internal_error","endpoint":"/verify","requestId":"6f1c…","category":"collector_threw","collector":"attribute.collectors[1] (EntitlementStoreCollector)","err":{"message":"entitlement store is down"}}
```

| イベント | 応答 | `category` | 併せて示すもの |
|---|---|---|---|
| `collector_timeout` | `403 collector_timeout` | `collector_timeout` | `collector`: `verify.collectorTimeoutMs` を超えたエントリ、または pipeline が `verify.collectorDeadlineMs` を超えた場合はリストそのもの（`attribute.collectors`） |
| `rule_timeout` | `403 rule_timeout` | `rule_timeout` | `rule`: `{ ruleType, code }` |
| `attribute_conflict` | `403 attribute_conflict` | `attribute_conflict` | —（2 つのコレクターが食い違った。どちらか一方だけの責任ではない） |
| `verify_internal_error` | `500 internal_error` | `collector_threw`、`rule_threw`、`body_rejected`、`internal` のいずれか | `collector_threw` なら `collector`、`rule_threw` なら `rule` |

`category` はこの 7 値の閉じた集合なので、`err.message` への正規表現ではなく等値でフィルタしてください。`collector` は `attribute.collectors` / `rule.collectors` 内のエントリ位置とクラス名で、どちらも設定で決まります。`body_rejected` は deny エンベロープが 4xx に対応付けていない body parser の失敗（router の手前の何かがストリームを読んでしまった等）、`internal` は decision 自身の collect や評価から出てきたのではないもの — throw した resource parser や authenticator（何を throw したかによらず）— です。JWKS に到達できない場合はここに含まれません: それは判定の前に `503 verification_unavailable` で応答され、`jwt_verification_unavailable` としてログに出ます。

router がこれらの行に加えるものは、資格情報・クレーム・`context` のいずれも含みません。category は列挙値です。collector はその decision についてコレクターのランナーが記録したもので、エラーから読んだ名前ではありません — 自分で作った `CollectorTimeoutError` を throw してもコレクターは名前を付け替えられません — 何も記録されていないタイムアウトは `collector: "unattributed"` です。ルールの `ruleType` と `code` はルールコレクターがリクエストごとに組み立てうるため、識別子の形（英字で始まり、英数字・`_`・`.`・`-` が続く 64 文字以内）の場合だけ載り、それ以外は `redacted` になります。リクエスト ID は下記のとおり検証済みです。`err` は throw されたエラーそのものですが、例外が 1 つあります: core が定義する 3 つの deny エラー（`CollectorTimeoutError`、`RuleTimeoutError`、`AttributeConflictError`）はメッセージと自身のフィールドにコレクター・ルール・属性キーを含むため、分類されたコレクターやルール、同じ識別子の形に制限した属性キー、ヘッダ行だけの stack で組み立て直したものを記録します。それ以外のエラーのメッセージは、その作者の責任です。

**リクエストの相関.** 呼び出し元が送った `x-request-id` は、decision エンドポイントが返すすべての応答 — allow、deny、拒否、`500` — にレスポンスヘッダとしてそのまま返され、上記すべての行と `decision` 行に `requestId` として載ります。これで deny を enforcement 側サービス自身のログと突き合わせられます。載せるのは `A-Z a-z 0-9 - _ . : + / = #` からなる 1〜128 文字の場合だけです（UUID、ULID、16 進や W3C のトレース ID、base64、protobuf.interceptors 自身の ID はすべて収まります）。それ以外の値は送られなかったものとして扱い — 返さず、ログに出さず、コレクターにも渡しません — 呼び出し元が送らなかった場合にサーバー側で ID を採番することもありません。

### どの policy revision が決めたかを記録する

policy の更新後や rolling deployment の最中は、決定の結果と rule code だけでは、どの policy の *内容* がそれを生んだのかが分かりません。Cedar の policy は本文が変わっても id を保つからです。そこで policy evaluator を背後に持つ Rule は、answer ごとにその背後の evaluation を報告します（#244）:

```json
"evaluated": [{ "code": "cedar_deny", "message": "Denied by Cedar policy", "passed": false,
                "evaluation": { "status": "completed", "revision": "sha256:9f2c…" } }]
```

| `evaluation` | 意味 |
| --- | --- |
| `{ "status": "completed", "revision": "sha256:…" }` | evaluator がその revision に対して答え（permit、forbid、または該当 policy なし）に到達し、それを保証している |
| `{ "status": "failed", … }` | evaluator を呼んだが、きれいな答えが得られなかった: 呼び出しの失敗、Cedar の evaluation error、engine が load したものと別の policy set から答えた、または `requireConfirmedRevision` の下で engine が revision を名指さなかった。Rule は fail-closed で失敗した。**この deny を生んだ policy は無い** |
| `{ "status": "not_invoked" }` | evaluator に問う前に Rule が失敗した（request を組み立てられなかった）。revision 系のキーはどちらも無い。何も評価されていない |
| `"revision": null` と `"loadedRevision": "sha256:…"` | evaluator は走ったが、何を評価したかを確定できない。out-of-process の `http` engine の answer はすべてこれ（cedar-agent は自分が何を保持しているかを言わない）。`loadedRevision` はこの verifier が boot 時に load したもの。記録する価値はあるが、**何が走ったかの証明ではない** |
| 無い | Rule は何も報告していない。TypeScript の Rule には名指すべき policy source が無く、決めたのはデプロイされた版とその config。古い verifier や opt-in していない verifier の答えもこれ。**無い = 不明** |

**どの policy が決めたか（#199）。** `completed` の evaluation は、答えを決めた policy も名指せます — allow なら該当した permit、deny なら該当した forbid です:

```json
"evaluation": { "status": "completed", "revision": "sha256:9f2c…",
                "determiningPolicies": ["30-forbid-contractors"] }
```

`determiningPolicies` は Rule の提供者が名付ける policy id の集合で、どの policy も該当しなかったときは空のリストです。最大 `DETERMINING_POLICIES_MAX`（32）個、各 id は `POLICY_ID_FORBIDDEN_RANGES` の文字 — 制御文字と、行を改行・並べ替え・隠す文字 — を含まない、well-formed な 1〜128 UTF-16 単位の文字列です（`POLICY_ID_MAX_LENGTH`）。evaluator がそれを超えて名指したもの — 上限を超えた分や、その形に収まらない id — は `determiningPoliciesOmitted` に件数として入ります（0 でないときだけ現れます）。`"revision": null` の横にある id は revision と同じく未確認で、evaluator が保持していた何らかの set の policy を指します。`failed` と `not_invoked` の evaluation はどちらのキーも持ちません。その答えはどの policy も決めていないからです。知らない Rule も持ちません — **無い = Rule が言わなかった**。Rule はこれを reporter を通じて名指します（`report.boundDeterminingPolicies`）。それは検査する core の上限を当て、キーより古い core には付いていないので、報告するパッケージは server より先に更新できます。古い server の下では失敗せず、id を除いた残りを報告します。deny の `code` は変わりません。id はその横に並ぶもので、置き換えるものではありません。

Cedar の Rule グループはこれを報告し、id は policy ファイルの名前から作られます（`30-forbid-contractors`、複数の policy を持つファイルの 2 つ目なら `20-rules#2`） — [`packages/cedar`](packages/cedar/README.md#policy-revision-which-policies-decided) を参照。

参照は報告した Rule の outcome に載るので、2 つの policy source の下で下された決定は 2 つの revision を持ち、1 つが両方を代表することはありません。batch では entry ごとに自分のものを持ちます。batch は snapshot を固定しませんし、policy set が boot 時に 1 回だけ load される間は固定する必要もありません。各 replica は *自分が* 評価した snapshot を報告するので、rolling deployment 中に同じ request への 2 つの答えを見分けられます。policy の評価なしに作られた deny — router の `collector_timeout`、`rule_timeout`、`attribute_conflict` と、evaluator の `no_applicable_rule` — は group を持たないので evaluation も無く、評価前に拒否された request（`400`、`401`、`503`）はそもそも決定ではありません。どちらも「policy が決めた」と記録されることはありません。

**どこに出るか。** `decision` イベントには常に `evaluations` として載ります（決めた policy も含みます）。response に載るのは `verify.evaluationInResponse = "include"` のときだけです（既定は `"omit"` で、その場合 response はキー単位でこれまでと同一）。XACML の `ReturnPolicyIdList` や OPA の `?provenance=true` と違って opt-in が呼び出し側ではなくデプロイ側にあるのは、これが「policy set がいつ変わったか」「deny が policy によるものか engine の失敗か」「各 answer をどの policy が決めたか」を、受理される token の保持者全員に伝えるからです。それが問題になる環境では [`http.callerAuth`](#設定) と併用してください。

**アプリケーションが保存するもの。** 許可または拒否した操作ごとに、`decision`、deny の `code`、`reason`（各 `evaluation` を含む）、そして自分が送った `x-request-id`。PDP の `decision` イベントは同じ `requestId` と同じ `evaluations` を持つので、2 つの記録は id で結合できます。batch では id に加えて entry の `resource` と `action` で結合します。revision を *必須* とする client は、satisfy した outcome に文字列の `revision` が無い allow を「未確定」として扱い、どうするかを自分で決めます。PDP 側では、Cedar collector の `requireConfirmedRevision = true` がそのような answer を出ていく前に deny に変えます（決して満たせない engine は boot で拒否します）。

**revision が約束しないこと。** revision が識別するのは policy の内容です。`packages/cedar` では `*.cedar` ファイルの名前と本文（[アルゴリズム](packages/cedar/README.md#policy-revision-which-policies-decided)）。attribute の mapping、`onNoDeterminingPolicy`、evaluator の版、決定に使われた attributes も答えを左右しますが、どれも revision には含まれません。決定を再現するにはそれらも必要です。revision が教えるのは「どの policy に対して再現すべきか」であって、「再現すれば一致する」ことではありません。

### メトリクス

`GET /metrics`、Prometheus text exposition format:

| メトリクス | 種別 | ラベル |
|---|---|---|
| `auth_decisions_total` | counter | `decision` |
| `auth_denials_total` | counter | `code` |
| `auth_decision_duration_seconds` | histogram | `decision` |
| `auth_collector_failures_total` | counter | `collector`, `category` |
| `http_request_duration_seconds` | histogram | `method`, `route`, `status` |
| `auth_policy_verifier_*` | 各種 | Node プロセス既定メトリクス |

`http_request_duration_seconds` は [auth.provider](https://github.com/o3co/auth.provider) と名前もラベル集合も一致するので、1 つの Prometheus job でスタックの両側を賄えます。

**すべてのラベルは有界です。** 有界でないラベルは値ごとに新しい時系列を作り出し、それは監視すべき対象を監視する仕組みそのものをメトリクスエンドポイントが落とす経路だからです。`resource` / `action` / `sub` はそもそもラベルにしていません — これらはリクエスト（ボディまたはトークン）由来で、高カーディナリティが意味を持つログ行の側に属します。`route` は Express の route パターンでマッチしないものは `route="unmatched"` に潰れ、`method` は allowlist でそれ以外は `"other"`、`code` は異なる値 32 個で打ち止めです。`auth_collector_failures_total` の `collector` は設定されたエントリ（同じく 32 個で打ち止め）、`category` は `collector_timeout` か `collector_threw` です。

**`/metrics` は `http.callerAuth` でゲートしていません。** Prometheus の scrape config が持つのは `authorization` / `basic_auth` / `oauth2` であって任意ヘッダではないため、`x-caller-token` でゲートすると標準の scraper から scrape 不能になり、*判定* を認可する資格情報を監視システムに渡す運用へ追い込むことになります。このエンドポイントが公開するのは有界ラベル上のカウントとレイテンシだけで、個々の判定に関する情報は含みません。境界となるのは bind アドレスで、既定はループバックです（#108）— scraper はホスト側に置き（同一 Kubernetes Pod のサイドカーはネットワーク名前空間を共有するので、既定のまま `127.0.0.1:3000/metrics` に到達できます）、`0.0.0.0` に bind せざるを得ない場合は `/verify` と同様にネットワーク層でポートを制限してください。

## 開発

```bash
pnpm install
pnpm -r build    # 全パッケージビルド
pnpm -r test     # 全テスト実行
```

## Docker

```bash
npx @o3co/create-auth-policy-verifier my-verifier
cd my-verifier
make build IMAGE=my-verifier
docker run -p 3000:3000 \
  -e HTTP_HOSTNAME=0.0.0.0 -e HTTP_CALLER_AUTH_TOKEN=<secret> \
  -e OAUTH_JWT_SECRET=$(openssl rand -hex 32) my-verifier
```

`make build` は `runtime` 段を `--pull --no-cache-filter=runtime` でビルドするので、
ビルドのたびに Node 系列の最新 patch と Alpine の現在のパッケージを取り込みます。
runtime イメージは apk 以外のパッケージマネージャーを持ちません。ビルドで使った
npm・npx・corepack・pnpm を取り除くので、そこでは `docker exec … npm` は動きません。
スキャフォルダーが `pnpm-lock.yaml` を生成します。イメージは
`--frozen-lockfile` でビルドするため、lockfile が無いとビルドできません。

`HTTP_HOSTNAME=0.0.0.0` はポートに到達するために必須です — 設定は既定で
loopback に bind し、コンテナの `HEALTHCHECK` はこれが未設定のとき
`unhealthy` を報告します（取り繕いません）。ポートを公開することは同時に
`HTTP_CALLER_AUTH_TOKEN` を必要にします: `/verify` は認可判断を返すため、
資格情報なしで到達可能なポートは、そこへ経路を持つ誰にでも応答します。詳細は
[`templates/standalone/README.ja.md`](templates/standalone/README.ja.md#docker)。

## 関連プロジェクト

- [auth.provider](https://github.com/o3co/auth.provider) — OAuth 2.0 / OIDC プロバイダー（認証とトークン発行）
- [auth.proxy](https://github.com/o3co/auth.proxy) — トークン検証リバースプロキシ
- [protobuf.interceptors](https://github.com/o3co/protobuf.interceptors) — gRPC / ConnectRPC 向け protobuf method option 認可 interceptor (認可判定にこのサービスを呼び出す)
- [auth](https://github.com/o3co/auth) — アーキテクチャドキュメントと E2E テスト

## カバレッジ

package 単位のカバレッジは Codecov で flag ごとに分けて追跡しています:

- [core](https://codecov.io/gh/o3co/auth.policy-verifier?flag=core) — エンジンコア
- [builtins](https://codecov.io/gh/o3co/auth.policy-verifier?flag=builtins) — 組み込み collector / rule
- [server](https://codecov.io/gh/o3co/auth.policy-verifier?flag=server) — HTTP サーバ層

ローカル実行は `pnpm run test:coverage` で、各 package の `coverage/` 以下にレポートが出力されます。

## ライセンス

Apache License 2.0 — Copyright 2026 1o1 Co. Ltd.
