# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and version sections follow the release labeling policy in
[`docs/release-policy.md`](docs/release-policy.md).

## [0.18.4] - 2026-12-10

### Security

- **The standalone template's image runs Node 26.15**
  (`create-auth-policy-verifier`,
  [#347](https://github.com/o3co/auth.policy-verifier/pull/347)). Node.js's
  [December 2026 security release](https://nodejs.org/en/blog/vulnerability/december-2026-security-releases)
  fixes Node 26 in 26.15.0 alone; the 26.13 minor the template followed gets
  none of its fixes. They include four High issues: a TLS client that stays
  `authorized` after renegotiating to an untrusted certificate
  (CVE-2026-143942), IP SAN matching skipped for a bracketed IPv6 literal
  (CVE-2026-143943), an HTTP/2 use-after-free (CVE-2026-143941) and a PEM key
  that blocks the event loop (CVE-2026-143948), with Medium issues in TLS
  session resumption, SNI and mTLS checks. The template's `Dockerfile` now
  builds `FROM node:26.15-alpine`.

  **Action, for an app scaffolded before this release:** the scaffold copied
  the template once, so upgrading does not change your `Dockerfile`. Change
  its `FROM` line to `node:26.15-alpine`, build with
  `docker build --pull --no-cache-filter=runtime --target runtime .`, and
  redeploy. An app scaffolded from this release already builds on 26.15.

### Changed

- **Development only: CI, the docs build and the release workflow run Node
  24.24** ([#347](https://github.com/o3co/auth.policy-verifier/pull/347)),
  the same security release's fix for Node 24.
- **Development only: rimraf's glob resolves 14.0.9 and its minimatch
  11.0.12** ([#348](https://github.com/o3co/auth.policy-verifier/pull/348)),
  clearing GHSA-qxr8-q827-836c, GHSA-c6wh-w8c3-cv3g, GHSA-cf2h-pxjq-68xw,
  GHSA-c859-jr93-m5j4 and GHSA-hqmv-qgp3-jx75. typedoc's own minimatch stays
  at 10.2.5: no 10.x is patched, and minimatch 11 breaks typedoc's glob entry
  points. None of these reach a published package or the template's image.
- **Development only: the image scan runs on `develop`, the latest release
  and each supported minor's newest tag, and the latest release's template
  image is built and scanned daily**
  ([#339](https://github.com/o3co/auth.policy-verifier/pull/339),
  [#342](https://github.com/o3co/auth.policy-verifier/pull/342)).

## [0.18.3] - 2026-11-13

### Security

- **The standalone template's runtime image carries no package manager but
  apk** (`create-auth-policy-verifier`,
  [#340](https://github.com/o3co/auth.policy-verifier/pull/340)). The npm that
  `node:26.13-alpine` bundles (11.20.0) contains brace-expansion 5.0.9
  (CVE-2026-102276, CVE-2026-102278) and undici 6.28.0 (CVE-2026-109383,
  CVE-2026-109869, CVE-2026-19534, CVE-2026-87018), which Trivy reports as 6
  HIGH in an image built from the 0.18.2 template. The verifier runs
  `node dist/main.mjs` and never calls npm, so the template's `runtime` stage
  now deletes npm, npx, the npm cache under `/home/node/.npm`, corepack with
  its `pnpm`/`pnpx`/`yarn`/`yarnpkg` shims, and any `/opt/yarn-v*`. The
  `test` and `develop` stages keep pnpm. The files stay in the lower layers,
  so a scanner that reads every layer still lists them; one that reads the
  final filesystem, as Trivy does by default, no longer does.
  `docker exec <container> npm …` (or `npx`, `pnpm`, `corepack`) now fails;
  debug with the `develop` target or another image.

  **Action, for an app scaffolded before this release:** the scaffold copied
  the template once, so upgrading does not change your `Dockerfile`. Copy the
  new `RUN` from the template's `runtime` stage into yours, as root, before
  `USER node`; build with
  `docker build --pull --no-cache-filter=runtime --target runtime`; then
  redeploy. An app scaffolded from this release already does this.

### Changed

- **Development only: the `template-image` CI job fails when the runtime
  image holds any package manager but apk**
  ([#340](https://github.com/o3co/auth.policy-verifier/pull/340)).

## [0.18.2] - 2026-11-13

### Security

- **The standalone template's image takes Alpine's current packages at each
  build** (`create-auth-policy-verifier`,
  [#336](https://github.com/o3co/auth.policy-verifier/pull/336)). The official
  Node image is rebuilt only some time after Alpine publishes a fix, so
  `--pull` alone does not bring Alpine's fixes in: on 2026-11-13
  `node:26.13-alpine` (Alpine 3.24.4) still held `zlib-1.3.2-r1`, which image
  scanners report as CVE-2026-4738 (critical), while the Alpine 3.24
  repository already had `zlib-1.4-r0`. In the image only apk links that
  library; Node links its own zlib, which a Node patch changes and `--pull`
  brings in. The template's `runtime` stage now runs `apk upgrade --no-cache`,
  and `make build` builds with `--pull --no-cache-filter=runtime`, since a
  cached `apk upgrade` layer keeps the packages of an earlier build.

  **Action, for an app scaffolded before this release:** the scaffold copied
  the template once, so upgrading does not change your `Dockerfile` or
  `Makefile`. Add `RUN apk upgrade --no-cache` to the `runtime` stage, as
  root, before `USER node`; build with
  `docker build --pull --no-cache-filter=runtime --target runtime` (compose:
  `build: { pull: true, no_cache: true }`; `docker/build-push-action`:
  `pull: true` and `no-cache-filters: runtime`); then redeploy. A running
  image is not fixed by changing the file. An app scaffolded from this
  release already does this.

### Fixed

- **The README's Docker command builds the runtime image**
  ([#336](https://github.com/o3co/auth.policy-verifier/pull/336)). It read
  `docker build -t my-verifier .`, which has no `--target` and so built the
  last stage, `develop` (`pnpm run debug`). It now reads
  `make build IMAGE=my-verifier`.

### Changed

- **Development only: CI builds the template's image and fails on an Alpine
  package older than the repository's**
  ([#337](https://github.com/o3co/auth.policy-verifier/pull/337)).

## [0.18.1] - 2026-11-07

### Security

- **qs 6.16.1 for GHSA-6pq8-jhm2-2vcw** (`.server`,
  [#327](https://github.com/o3co/auth.policy-verifier/pull/327)).
  `qs` 6.7.0–6.16.0 is affected by
  [GHSA-6pq8-jhm2-2vcw](https://github.com/advisories/GHSA-6pq8-jhm2-2vcw)
  (moderate): `qs.stringify` with `arrayFormat: 'comma'` throws an uncaught
  `TypeError` on an array element whose own `toString` is not callable, a
  denial of service. It reaches `.server` through `express ^5.3.0`, whose
  `qs ^6.16.0` range already admits the fix. This repository's lockfile, and
  so the release build and the standalone template built from it, now
  resolve 6.16.1. No code change.

  **Action, for every deployment that serves HTTP, on any version:** the
  override lives in this repository's `pnpm-workspace.yaml` and is not
  published, so upgrading `.server` does not by itself move `qs`. Your own
  lockfile decides. Refresh it so that `qs` resolves to 6.16.1 or later
  (`pnpm update qs`, or the equivalent for your package manager), then
  rebuild; an image built with `pnpm install --frozen-lockfile`, as the
  template's `Dockerfile` does, keeps the old version until the lockfile
  changes. An app scaffolded today already resolves a fixed version.
- **Development only: glob 14.0.4 and minimatch 11.0.5 under rimraf**
  ([#332](https://github.com/o3co/auth.policy-verifier/pull/332)). `rimraf`
  moves to `^6.1.4`, which closes GHSA-3g3m-2fjr-6pw4 (`glob`) and
  GHSA-g3hv-75wg-m249 (`minimatch`), both moderate, in the `prebuild` step.
  No published package depends on `rimraf`. `typedoc`, which builds the API
  docs, still resolves `minimatch` 10.2.5 and only expands this repository's
  own entry-point patterns.

### Changed

- **`.cedar-wasm` pins `@cedar-policy/cedar-wasm` 4.14.0** (was 4.13.0,
  [#326](https://github.com/o3co/auth.policy-verifier/pull/326)). The Cedar
  CLI and agent equivalence suites pass on it unchanged.
- **`.server` and the standalone template depend on `jose` `^6.2.14`** (was
  `^6.2.12`,
  [#326](https://github.com/o3co/auth.policy-verifier/pull/326),
  [#330](https://github.com/o3co/auth.policy-verifier/pull/330)).
- **The standalone template's image is built on `node:26.13-alpine`** (was
  `node:26.12-alpine`,
  [#328](https://github.com/o3co/auth.policy-verifier/pull/328)).
- **Development only**
  ([#325](https://github.com/o3co/auth.policy-verifier/pull/325),
  [#329](https://github.com/o3co/auth.policy-verifier/pull/329)).
  `@biomejs/biome` moves to 2.6.4, with `biome.json` migrated and the Markdown
  formatter that 2.6 turns on left off; `vitest` and `@vitest/coverage-v8`
  move to 5.0.5 and `@types/node` to 26.6.6.

## [0.18.0] - 2026-10-25

### Security

- **body-parser 2.4.0 for GHSA-27r3-jxmh-p828** (`.server`,
  [#322](https://github.com/o3co/auth.policy-verifier/issues/322),
  [#323](https://github.com/o3co/auth.policy-verifier/pull/323)).
  `body-parser` 2.0.0–2.3.x is affected by
  [GHSA-27r3-jxmh-p828](https://github.com/advisories/GHSA-27r3-jxmh-p828)
  (CVE-2026-111181, high): denial of service via trailing bytes after a
  compressed request body. It reaches `.server` through `express ^5.3.0`,
  whose `body-parser ^2.3.0` range already admits the fixed 2.4.0. This
  repository's lockfile, and so the release build and the standalone
  template built from it, now resolve 2.4.0 (and `qs` 6.16.1, which 2.4.0
  pulls in). No code change.

  **Action, for every deployment that serves HTTP, on any version:** the
  dependency ranges `.server` publishes are unchanged, so upgrading this
  package does not by itself move `body-parser`. Your own lockfile decides.
  - Refresh it so that `body-parser` resolves to 2.4.0 or later
    (`pnpm update body-parser`, or the equivalent for your package manager),
    then rebuild. An image built with `pnpm install --frozen-lockfile`, as
    the template's `Dockerfile` does, keeps the old version until the
    lockfile changes.
  - `pnpm audit --prod` reports the advisory while 2.3.x is still resolved.
  - An app scaffolded today already resolves 2.4.0.

### Changed

- **BREAKING (operator-written config): the standalone template's loader
  refuses an unquoted `+` and keys named `__proto__`, `constructor` or
  `prototype` at boot** (`@o3co/create-auth-policy-verifier`,
  [#321](https://github.com/o3co/auth.policy-verifier/pull/321)). The
  template now depends on `@o3co/ts.hocon` `^1.14.3` (was `^1.13.0`), and
  `.server` on `zod` `^4.6.7` (was `^4.6.6`). The template also declares
  `zod` directly, because ts.hocon's Zod entry point imports it at runtime.
  - A `+` outside quotes is a parse error (`ParseError: reserved character
    '+' is not allowed outside quotes`). HOCON reserves it there. Examples:
    `oauth.jwt.tokenType = at+jwt`, or
    `expiresAt = 2026-09-01T09:00:00+09:00` in a rotation overlay. Before,
    each read as a string.
  - A key named `__proto__`, `constructor` or `prototype`, anywhere in the
    config (collector entries and a custom authenticator's sub-block
    included), is a `ZodError` naming the key. Before, `__proto__` was
    silently dropped and the other two were kept.
  - A numeric literal that overflows, such as `verify.maxBodyBytes = 1e999`,
    is now refused with a parse error instead of the bound's message. It
    was refused before as well.
  - The shipped `application.conf` and every `${?ENV}` path it documents
    read value for value as before. A value substituted from an environment
    variable is never parsed, so it can carry a `+` as it is.

  **Action:** in an operator-written config file, quote every value that
  carries a `+` (quoting every timestamp is the safe habit), and rename any
  key named `__proto__`, `constructor` or `prototype`. An app scaffolded
  with 0.17.0 that refreshes its lockfile already resolves ts.hocon 1.14.3,
  since 1.14.3 is inside `^1.13.0`, so these refusals reach it without this
  release.

## [0.17.0] - 2026-10-23

### Added

- **`oauth.jwt.secretEncoding` names how the HS256 secret becomes key
  bytes** (`.server`,
  [#315](https://github.com/o3co/auth.policy-verifier/issues/315),
  [#316](https://github.com/o3co/auth.policy-verifier/pull/316)). It takes
  `"utf8"`, `"hex"` or `"base64"`, and it applies to `secret` and to every
  `previousSecrets[].secret`. The default, `"utf8"`, is the text's own bytes,
  the reading this verifier has always applied, so a deployment that does not
  set the key behaves as before. `"hex"` accepts whole bytes of hex only, and
  `"base64"` accepts strict, padded, standard base64 only. The standalone
  template also reads it from `OAUTH_JWT_SECRET_ENCODING`. Under `"hex"` and
  `"base64"` the 32-byte floor is judged on the decoded bytes. A secret that
  does not decode under the named encoding refuses boot, and the message
  names the key without echoing the value.

  A `secretEncoding` outside the three values refuses boot in every mode and
  algorithm, `insecure-decode` and the asymmetric algorithms included, so a
  typo never becomes `"utf8"`. A config file (`AppConfigSchema`) and a
  hand-built config passed to `createApp` are refused in the same words. The
  key is new, so no existing config is affected.

  New exports, for a custom key resolver that wants the same reading:
  `checkSecretEncoding`, `decodeSecret`, `SECRET_ENCODINGS`,
  `DEFAULT_SECRET_ENCODING`, and the types `SecretEncoding` and
  `SecretEncodingCheck`. `decodeSecret` only decodes; validate the secret with
  `parseHs256Rotation` or `checkHs256Rotation` first. `describeWeakSecret`
  takes the encoding as an optional third argument.

  **Action, for a deployment that verifies HS256 tokens from auth.provider
  0.18 or later:** set `secretEncoding` to the reading the provider applies,
  or every token is answered `401` with nothing at boot to say why.
  - auth.provider 0.18 reads `keys.signing.secret` as its
    `keys.signing.secret-encoding` names. When that key is unset, it reads the
    secret as hex if the value is whole bytes of hex, and as base64
    otherwise. This verifier reads the same string as `"utf8"` unless told
    otherwise, so the same secret gives two different keys.
  - If the provider sets `secret-encoding`, set the same value here.
  - If it leaves it unset, set `"hex"` for a secret that is whole bytes of
    hex and `"base64"` otherwise. Or set `secret-encoding = utf8` on the
    provider and leave this key unset.
  - A deployment paired with an issuer that signs with the string's own
    bytes, auth.provider 0.17 included, needs nothing.

### Changed

- **BREAKING (types): `Hs256Rotation` gains a required `secretEncoding`**
  (`.server`, [#316](https://github.com/o3co/auth.policy-verifier/pull/316)).
  `parseHs256Rotation` and `checkHs256Rotation` now return the resolved
  encoding with the rotation, `"utf8"` when the config omits it.
  - Code that builds an `Hs256Rotation` as an object literal fails
    typecheck until it adds `secretEncoding`. `"utf8"` keeps the old reading.
  - Code that compares their result by exact equality (`toEqual`,
    `deepStrictEqual`) sees one more field.
  - The parsed config changes the same way. In the `AppConfig` type,
    `oauth.jwt.secretEncoding` is required, as `audienceClaim` already is. A
    TypeScript caller that builds an `AppConfig` literal for `createApp` adds
    `secretEncoding: "utf8"`. A config parsed through `AppConfigSchema` gets
    the key filled in, so an exact-equality comparison on the parsed
    `oauth.jwt` also sees one more key.

## [0.16.3] - 2026-10-23

### Fixed

- **`PayloadSubjectIdCollector` reads the client from `client_id` as well
  as `azp`** (`.builtins`,
  [#317](https://github.com/o3co/auth.policy-verifier/issues/317),
  [#318](https://github.com/o3co/auth.policy-verifier/pull/318)). Before
  this release it set `ATTR_CLIENT_ID` from `azp` only. An RFC 9068 JWT
  access token names its client in `client_id` (RFC 9068 §2.2) and usually
  carries no `azp`, so for such tokens `ATTR_CLIENT_ID` was never set.
  Tokens of that shape include those from auth.provider 0.18 and later,
  and Cognito access tokens. A rule that reads the client saw nothing for
  them. Such tokens now set the client, and rules that read it are
  evaluated against it. A grant-by-client rule that used to deny them may
  now allow them, as intended. Tokens that carry only `azp`, Clerk session
  tokens included, behave as before.

  Neither claim takes precedence. `ATTR_CLIENT_ID` is set when the client
  claims a token carries are non-empty strings that name the same client.
  It stays unset when `client_id` and `azp` disagree, or when either one is
  present with any other value. The collector does not guess which one is
  meant. Only the subject's own properties count as claims.

  **Action:** for most deployments, none.
  - The tighter behaviour applies only to tokens whose two client claims
    disagree, or where one of them is malformed. Before this release such a
    token took its client from `azp`; now its client is unset.
  - The builtin comparison rules deny on an unset client, `AttrLiteralNotEqual`
    and `AttrLiteralNotIn` included.
  - A restriction that acts only when the client *is* X lets an unset client
    through. Examples are a hand-written restricting rule whose `verify` is
    `attrs.get(ATTR_CLIENT_ID) !== "X"`, or a Cedar `forbid` guarded by
    `has`. Write restrictions on the client as allowlists ("the client is
    one of …"), or with a builtin rule.
  - A deployment that maps `client_id` onto `clientId` with
    `PayloadClaimAttributeCollector` gets no new conflict, because an
    identical second write is accepted. If such a token also carries a
    different `azp`, it is no longer refused with `AttributeConflictError`:
    the mapping alone sets `clientId` to the `client_id` value.

## [0.16.2] - 2026-10-22

### Security

- **The standalone template builds its image on Node.js 26.12.1**
  (`@o3co/create-auth-policy-verifier`,
  [#313](https://github.com/o3co/auth.policy-verifier/pull/313)). The
  template's `Dockerfile` moves from
  `node:26-alpine@sha256:0b36e8c1…` (Node 26.10.0) to `node:26.12-alpine`,
  the line that carries the
  [2026-10-21 Node.js security release](https://nodejs.org/en/blog/vulnerability/october-2026-security-releases).
  It fixes these vulnerabilities in the 26.x line:
  - High: CVE-2026-111497 (Brotli decoder out-of-bounds write, remote code
    execution), CVE-2026-105483 and CVE-2026-106069 (TLS certificate
    hostname bypasses), CVE-2026-105482 (`dns.resolve` truncates names at a
    NUL character).
  - Medium: CVE-2026-105481 (keep-alive socket processes a response written
    before the request was sent), CVE-2026-106072 (DNS SANs authenticate IP
    endpoints given as non-canonical IPv4), CVE-2026-106074 (`randomUUID()` /
    `randomInt()` entropy caches saved into startup snapshots and SEAs).
  - Low: CVE-2026-106070 (ZipFile returns attacker-controlled prefix bytes),
    CVE-2026-106071 and CVE-2026-106073 (Permission Model filesystem
    bypasses).

  **Action:** an app generated with 0.16.1 or earlier keeps the base image it
  was generated with. Regenerate it, or change its `FROM` line to
  `FROM node:26.12-alpine AS node-base`, then rebuild with `--pull`
  (`docker build --pull …` or `docker compose build --pull`). The library
  packages are republished at 0.16.2 with no change.

### Changed

- **The template's base image tracks the Node.js minor line, not a digest**
  ([#313](https://github.com/o3co/auth.policy-verifier/pull/313)). A rebuild
  of `node:26.12-alpine` takes that line's newest patch release, security
  fixes included; moving to another minor is a deliberate edit of the `FROM`
  line.
- **Development only.** CI and the release workflow run Node.js 24.22 with
  `check-latest`, so they resolve to the newest 24.22.x (24.22.1 today).
  Development dependencies are refreshed (biome, `@types/node`, vitest,
  supertest, vite, brace-expansion, markdown-it); the template's
  development dependencies follow. No code, wire or configuration change.

## [0.16.1] - 2026-10-20

### Changed

- **Dependencies.** `.server` now requires `express ^5.3.0` (was `^5.0.0`)
  and `zod ^4.6.6` (was `^4.6.5`). The standalone template, which
  `create-auth-policy-verifier` generates apps from, now requires
  `express ^5.3.0` and `pino ^10.4.0`. No code, wire or configuration change.

## [0.16.0] - 2026-10-01

This release has breaking changes. Upgrade every
`@o3co/auth.policy-verifier.*` package together to 0.16.0, explicitly: a
caret range on 0.15.x, which is what `@o3co/create-auth-policy-verifier`
writes into a scaffolded project, does not admit 0.16.0, and each package
pins the ones it depends on exactly (`.builtins`, `.cedar` and `.server` on
`.core`; `.cedar-wasm` on `.cedar`). Do not run `.builtins` 0.16.0 under a
`.server` older than 0.16.0: that server evaluates with its own copy of
`.core`, which does not know `restricts`, so `WithinDelegationRange` counts
there as a granting rule — a delegated token no policy rule applies to is
allowed by its range alone — and a group mixing restricting and granting
rules is not refused. A deployment that fetches its keys from a JWKS endpoint
answers differently during a key-set outage: read Changed before upgrading
one.

### Added

- **Delegated tokens are decided against their range** (`.builtins`,
  [#300](https://github.com/o3co/auth.policy-verifier/issues/300),
  [#301](https://github.com/o3co/auth.policy-verifier/pull/301)). A token a
  delegation grant issued carries its range as RFC 9396
  `authorization_details` entries of one type, each `{ "type", "path" }`, in
  the claims contract's grammar `(type(:id)?.)*action`; an entry contains a
  path it is a segment-wise prefix of, and an entry segment without an id
  contains the same type with any id. `DelegationRangeCollector { type,
  claim? }` writes the entries' paths to `ATTR_DELEGATION_RANGE`
  (`"delegationRange"`, reserved by `.builtins`). `DelegationRangeRuleCollector
  { type, claim? }` emits one `WithinDelegationRange` rule for the requested
  path `<resource>.<action>` when the token carries a range, and none
  otherwise. The rule restricts (see the next entry): a delegated token is
  allowed only what its range **and** the policies allow, never by its range
  alone, and a token without a range is decided as before. Fails closed: a
  path outside the grammar is left out of the range, a claim in another shape
  is a range that contains nothing, and an action of more than one element
  (`report.delete`) fails the rule. The resource string is the caller's, read
  in that grammar whatever resource parser is configured, so resources
  written in another grammar deny every delegated request; its parent chain
  is the caller's claim, to be confirmed by a collector of your own before a
  policy relies on it. The acting client (`act.sub`, RFC 8693 §4.1) reaches
  policies through `PayloadClaimAttributeCollector`
  (`{ from = "act.sub", to = "actorId" }`). New exports: `DelegationRangeCollector`,
  `DelegationRangeRuleCollector`, `WithinDelegationRange` (`ruleType`
  `delegation_range`, `code` `outside_delegation_range`), `parseRangePath`,
  `rangeContains`, `RangeElement`, `ATTR_DELEGATION_RANGE` and
  `BUILTINS_ATTRIBUTE_KEY_OWNER`; both collectors are registered by the
  builtins module. **What to do:** configure the pair with the same `type`
  (and `claim`, if overridden) — nothing checks that they agree, and where
  only the rule collector misses the token's entries the range is not
  enforced — and give them the `type` the issuer writes: a token whose
  entries are of any other type is decided as a token without a range. See the builtins README, "Delegated tokens: range and actor".

- **Restricting rules** (`.core`,
  [#302](https://github.com/o3co/auth.policy-verifier/pull/302),
  [#303](https://github.com/o3co/auth.policy-verifier/pull/303)). A rule
  marked `restricts: true` narrows what the granting rules allow and is never
  a reason to allow on its own. `evaluate()` counts only granting rules when it
  asks whether any rule applied, so a request only restricting rules apply to
  goes to `onEmptyRuleSet` and, under `"allow"`, is still held to its
  restrictions. A group mixing restricting and granting rules is refused with a
  `TypeError` before any rule runs (a group is an OR, so a restriction would
  satisfy it in place of the grant); recorded in `failures` under its
  `ruleType`. A restricting group's `RuleGroupOutcome` carries
  `restricts: true`. An unmarked rule grants, as every rule did, so no
  existing decision changes. New export: `isRestrictingRule`.

- **`restricts` on the wire and in the decision log** (`.server`,
  [#304](https://github.com/o3co/auth.policy-verifier/pull/304)).
  `reason.groups[].restricts` is `true` on a group of restricting rules and
  absent on a granting one; the wire contract (`responseEnvelopes.json`)
  declares it the one optional key of a group. The `decision` line's
  `satisfiedBy` names the rules of granting groups only, so an allow
  `onEmptyRuleSet = "allow"` let through past restricting groups carries an
  empty list. A mixed group answers `500`, logged as `rule_threw` naming the
  group. **What to do:** a client that reads `reason.groups` to find what
  granted an allow must leave restricting groups out; one that decodes groups
  strictly must accept the key.

### Changed

- **BREAKING (JWKS-backed deployments, wire): a key set that cannot be
  fetched is `503 verification_unavailable`, not `401 invalid_token`**
  (`.server`, [#298](https://github.com/o3co/auth.policy-verifier/issues/298),
  [#299](https://github.com/o3co/auth.policy-verifier/pull/299)). While the
  keys a token needs cannot be had from cache and cannot be fetched — a JWKS
  fetch that fails or times out, a JWKS endpoint answering non-200,
  unparseable JSON or a document that is not a key set, any other non-JOSE
  error — `/verify` and `/verify/batch` answer `503` with the deny envelope
  `{"decision":"deny","code":"verification_unavailable","message":"Token
  verification is unavailable"}`, the batch as a whole. A token that fails
  verification is still `401 invalid_token`, and so is one whose `kid` the
  fetched key set does not hold, within `oauth.jwt.jwksCooldownMs` of the
  last successful fetch; past it the unknown `kid` fetches the set again, and
  a fetch that fails is `503`. A cached key verifies through an outage only
  until the cached set is `oauth.jwt.jwksCacheMaxAgeMs` old (default 10
  minutes): from then until a fetch succeeds, every token verified against
  the JWKS is answered `503`, where 0.15.0 answered `401`. The wire answer now
  agrees with the `jwt_verification_unavailable` log line, which already
  covered the same cases. No `Retry-After` is sent. The wire contract gains
  `status.verificationUnavailable` and `codes.verificationUnavailable`.
  **What to do:** whatever keys on the verifier's statuses sees an IdP outage
  as 5xx now — the HTTP histogram's `status="503"`, SLOs and alerts, mesh
  outlier detection, retry-on-5xx. Mesh outlier detection that ejects on 5xx
  ejects every replica once an IdP outage outlasts `jwksCacheMaxAgeMs`. A PEP that treated 401 as "invalid
  token" stops doing so for an outage; `protobuf.interceptors` already
  reports any status but 2xx, 401 and 403 as an authorization-service error.

- **BREAKING (types): `AuthenticationResult`'s failure `code` gains
  `verification_unavailable`** (`.server`,
  [#299](https://github.com/o3co/auth.policy-verifier/pull/299)). Code that
  switches exhaustively over it, or maps it with a `Record`, sees one more
  member. A registered `TokenAuthenticator` may return it, for "could not
  tell whether the credential is good", and gets a `503`.

- **BREAKING (registered key resolvers): a refusal must be a jose error
  about the token** (`.server`,
  [#299](https://github.com/o3co/auth.policy-verifier/pull/299)). A key
  resolver's get-key function that refuses a token must throw a jose error —
  `JWKSNoMatchingKey` for an unknown `kid`. Any other throw is read as the keys
  being unavailable: `503` and an error-level line, where it was `401`. The
  token chooses the `kid`, so a resolver throwing a plain `Error` for an
  unknown one lets any caller produce both. The built-in resolvers already
  throw `JWKSNoMatchingKey`. Documented on `VerifyingJwtConfig.key` and in
  `docs/extending`.

- **BREAKING (a mapping onto `delegationRange`): the key is reserved**
  (`.builtins`, [#301](https://github.com/o3co/auth.policy-verifier/pull/301)).
  `PayloadClaimAttributeCollector` and `RequestContextAttributeCollector`
  refuse a mapping onto it when they are constructed, naming
  `@o3co/auth.policy-verifier.builtins` as its owner: list keys are unioned, so
  a mapping would widen the range `DelegationRangeCollector` read. **What to
  do:** a deployment that mapped a claim or request field to `delegationRange`
  renames its key.

- **The standalone template's base image** moves to a newer
  `node:26-alpine` digest.

### Fixed

- **BREAKING (boot): a caller-auth token or header no request can present is
  refused at boot** (`.server`,
  [#295](https://github.com/o3co/auth.policy-verifier/issues/295),
  [#296](https://github.com/o3co/auth.policy-verifier/pull/296)). Such a value
  used to boot, and every `/verify` and `/verify/batch` was then answered
  `401 caller_unauthenticated`. Both boundaries — `AppConfigSchema` and
  `resolveCallerAuth` / `createCallerAuthMiddleware` — now refuse a
  `http.callerAuth.token` that is empty or blank (however spelled), begins or
  ends with a space or tab (Node strips them from a header value), holds a
  control character other than a tab (a secret stored with its trailing `\n`
  is the common case), or holds a character above U+00FF (Node reads header
  bytes as Latin-1); and a `http.callerAuth.header` that is not an RFC 9110
  token, whether or not a token is set. `AppConfigSchema` reports a bad header
  and a bad token together. **What to do:** a deployment that started and
  refused every request now fails at boot naming the field — fix the value.
  The deployments that work today and stop starting set a header name that is
  not an RFC 9110 token and no token, so the gate was off:
  `HTTP_CALLER_AUTH_HEADER` outside token characters (`X Caller`), or a
  hand-built `createApp` / `resolveCallerAuth` config whose tokenless
  `callerAuth.header` is empty, not a string, or outside token characters.
  Unset the header or correct it.

## [0.15.0] - 2026-09-28

This release has breaking changes. Upgrade every
`@o3co/auth.policy-verifier.*` package together to 0.15.0, explicitly: a
caret range on 0.14.x, which is what `@o3co/create-auth-policy-verifier`
writes into a scaffolded project, does not admit 0.15.0, and each package
pins the ones it depends on exactly (`.builtins`, `.cedar` and `.server` on
`.core`; `.cedar-wasm` on `.cedar`). Most of it is in the Cedar `http`
engine: read Security before upgrading a deployment that runs one.

### Security

- **BREAKING (Cedar `http` engine, an agent shared or replaced): an answer
  from a policy set this verifier did not load is refused** (`.cedar`,
  [#283](https://github.com/o3co/auth.policy-verifier/issues/283),
  [#287](https://github.com/o3co/auth.policy-verifier/pull/287),
  [#289](https://github.com/o3co/auth.policy-verifier/pull/289)). cedar-agent
  0.2.2 evaluates whatever set it holds, names no revision, and ignores a set
  sent with a request. Through 0.14.0, an agent whose set had been replaced —
  by anyone with its token, by an agent restarted on its own policies, by
  another replica sharing it — answered, and its answer was taken: with a
  `forbid` removed, the call came back allow. The engine now pushes each policy
  as `<file id>@<first 16 hex of the policy set's revision>` (`agentPolicyId`,
  exported), and every policy an answer names — each determining policy, and
  the policy each evaluation error names, read as Cedar prints it — must be
  one of this load's. Anything else is a deny with a `failed` evaluation,
  logged on the fault logger whatever `logEvaluationErrors` says:
  `cedar engine answered from a policy set this verifier did not load —
  denying`, with `foreign: "unknown policy"` or `"unreadable policy"`, and,
  when the id is one of this load's file ids under another load's mark, that
  `mark`. Decisions record the file ids; the marked ids show in the agent
  (`GET /v1/policies`), in the agent's evaluation-error strings the rule logs,
  and in a boot refusal's list of the ids sent. An agent image whose
  `reason` items are neither strings nor `{ policyId }` now denies every
  allow, saying `"unreadable policy"`. The
  mark comes from the revision, so replicas loading the same files push the
  same ids and do not refuse each other. Boot now warns when the agent is
  used without a token. **What to do:** run one agent per replica — the
  template's `cedar-engine` sidecar does. Replicas with different policy files
  that share an agent now deny every request a policy would permit, and log
  it, where 0.14.0 answered from whichever set was pushed last: during a
  rolling deploy, and after a rollback until the survivors restart. During the
  0.14.0 → 0.15.0 rollout itself, when a 0.14.0 replica starts against an
  agent that 0.15.0 replicas share, it pushes unmarked ids, and the 0.15.0
  replicas refuse every answer until they restart. If an agent must be
  shared, upgrade every replica together and restart them after any rollback.
  A log filter on the agent's own policy ids needs the marked form.

- **BREAKING (Cedar `http` engine, boot and service): the engine reads the
  agent's set back and refuses while it is not the one pushed** (`.cedar`,
  [#286](https://github.com/o3co/auth.policy-verifier/issues/286),
  [#290](https://github.com/o3co/auth.policy-verifier/pull/290)). No answer
  shows a token holder rewriting or deleting one of this load's policies under
  its own id, nor an agent that lost its set — restarted or recreated, it
  answered "no determining policy" to everything, a silent deny until the
  verifier restarted. The agent's own copy of the set shows both:
  `PUT /v1/policies` answers with it, and `GET /v1/policies` answers the same
  bytes while nothing has changed it.
  - **At boot**, the agent's answer to the push must be a set of exactly the
    ids sent, and one `GET` right after must return that same copy; otherwise
    the verifier refuses to start, saying what it got. The read gets a load
    deadline of its own (`CEDAR_LOAD_TIMEOUT_MS`, 10 s), so boot can take up
    to twice that; the same deadline bounds each read-back and each push
    again in service.
  - **In service**, one `GET` of the whole set runs behind an answer, never
    before one, when the wait since the last check has passed: each wait is
    drawn from half of `readBackIntervalMs` to all of it — a new key in the
    `CedarPolicyRuleCollector` entry, 1000 to 3600000, written as
    `maxAnswerBytes` is. Its default, 30000, is exported as
    `CEDAR_READ_BACK_INTERVAL_MS`; there is no environment variable for it —
    use `${?YOUR_VAR}` in the entry. While refusing, the set is read again
    after a second, doubling up to the interval.
  - **A set that differs** — a policy rewritten, deleted or added — refuses
    every answer without asking the agent (`foreign: "altered policy set"`).
    An agent that holds nothing is pushed into again, and answers resume: a
    restarted agent heals within an interval. Anything else is not pushed
    over; answers stay refused until the agent holds this load's set again —
    restarting the verifier pushes it.
  - **A set that cannot be compared** — an error status, a copy larger than
    `maxAnswerBytes`, something that is not a set, an answer broken off or
    late, or an agent that answered calls but cannot be connected to for a
    read — refuses every answer (`foreign: "unverifiable policy set"`). Only a
    connection that fails outright while no call is answered either leaves
    things as they were: the agent is down, and its calls fail on their own.
  - **An answer to a call that was out** when a refusal began is refused too,
    even if the set was restored before the answer arrived.
  - **Logs.** A refusal is a deny with a `failed` evaluation, logged on the
    fault logger as `cedar engine's agent does not hold, or does not show,
    the policy set this verifier loaded — denying without using its answer`,
    with `foreign`. The engine says each change once, on the logger the
    collector gives it:
    - errors that begin a refusal: `cedar agent's policy set is not the one
      this verifier pushed…` (with `changed`, `missing` and `added` counts,
      never ids or text), `cedar agent holds no policy set — restarted or
      recreated…`, `cedar agent did not answer its policy set in a way that
      can be compared…`, and `cedar agent answered authorization calls since
      the last check but its policy set could not be read back — blocked, or
      gone down since…`;
    - an error while refusing: `could not push the policy set to the cedar
      agent again — denying until it holds it`;
    - `cedar agent policy set read-back failed unexpectedly` (an error; it
      refuses nothing, and what the last check found stands);
    - `could not reach the cedar agent to read its policy set back…` (a
      warning, once per streak; nothing is refused);
    - `pushed the policy set to the cedar agent again — answering` (a
      warning) and `…holds this verifier's policy set again — answering`
      (info), when answers resume.

  It does not stop someone holding the agent's token: they can lift a refusal
  themselves — restore the set, or empty the agent so it is pushed again — and
  change it after the next check. The token remains the boundary, and the
  engine still does not declare `confirmsRevision`. Verified against
  `permitio/cedar-agent:0.2.2`, the image the template pins. **What to do:**
  - A proxy or gateway in front of the agent must pass `GET /v1/policies` with
    the token, and must pass the agent's answer to `PUT /v1/policies` through
    unchanged (not a `204`, an empty body or a rewritten one); otherwise the
    verifier fails to start.
  - `maxAnswerBytes` (1 MiB by default) now also bounds the agent's copy of the
    whole set, re-printed by its Cedar and possibly larger than your files. A
    set that loaded on 0.14.0 and whose copy is past it fails boot with
    `answered the policy load with more than 1 MiB — refused; set
    maxAnswerBytes higher…`. Check before upgrading —
    `curl -sS -H "Authorization: $CEDAR_AUTHENTICATION"
    "$CEDAR_ENDPOINT/v1/policies" | wc -c` — and raise `maxAnswerBytes` if it
    is near the bound.
  - Alert on the new errors above. During an agent outage, once a check
    finds the agent gone, denials are logged as the read-back refusal rather
    than as `cedar authorization call failed` — on the fault logger, whatever
    `logEvaluationErrors` says, so one error line per request. The refusal's
    first line is `…could not be read back — blocked, or gone down since…`
    when the connection fails outright after calls were answered, or `…in a
    way that can be compared…` with `reason: "no answer within 10000 ms"` when
    the agent stops answering without refusing the connection.
  - A `fetch` passed to `createCedarHttpEngine` must return the agent's body
    to the push and answer `GET /v1/policies` (sent with `cache: "no-store"`).

### Added

- **Which policies determined an answer** (`.core`, `.cedar`,
  [#199](https://github.com/o3co/auth.policy-verifier/issues/199),
  [#279](https://github.com/o3co/auth.policy-verifier/pull/279),
  [#280](https://github.com/o3co/auth.policy-verifier/pull/280)). A
  `completed` `RuleEvaluation` may carry `determiningPolicies` — for an allow
  the permits that applied, for a deny the forbids — and
  `determiningPoliciesOmitted`, the count of those beyond the bound. The Cedar
  collector reports them, sorted and named for their files
  (`30-forbid-contractors`, `20-rules#2`); `[]` when no policy applied. They
  are on the `decision` log line always, and in the response only under
  `verify.evaluationInResponse = "include"`, which now also tells any holder
  of an accepted token which policies determined each answer. At most
  `DETERMINING_POLICIES_MAX` (32) ids, each 1 to `POLICY_ID_MAX_LENGTH` (128)
  UTF-16 units of well-formed text outside `POLICY_ID_FORBIDDEN_RANGES` —
  about 4 KiB of ASCII per evaluation, at most 12 KiB of UTF-8. A rule names
  them only through `report.boundDeterminingPolicies(names)`, which applies
  the bounds of the core that checks the report; a reporter without it — an
  older core, a wrapped or `.bind()`-ed one — reports the evaluation without
  them, so `.cedar` can be upgraded ahead of the server. New exports: `.core`
  `isReportablePolicyId`, `DETERMINING_POLICIES_MAX`, `POLICY_ID_MAX_LENGTH`,
  `POLICY_ID_FORBIDDEN_RANGES` and the types `BoundDeterminingPolicies`,
  `DeterminingPolicies`, `EvaluatedRevision`; `.cedar` `namePolicies` and
  `NamedPolicy`, the one place a policy id is made. `responseEnvelopes.json`
  states the keys and their bounds for a non-JS client. **What to do:** a
  decision-log schema or a client parsing `evaluation` must accept the new
  keys; clients must ignore unknown keys inside `evaluation`.

- **`sharedEntity` in the `CedarPolicyRuleCollector` entry** (`.cedar`,
  [#282](https://github.com/o3co/auth.policy-verifier/issues/282),
  [#285](https://github.com/o3co/auth.policy-verifier/pull/285)): `"strict"`
  (default) or `"merge"`; anything else refuses to start. Its type is
  exported as `SharedEntity`. See Fixed.

- **`readBackIntervalMs`**, `CEDAR_READ_BACK_INTERVAL_MS`, and the
  `createCedarHttpEngine` options `now` and `random` (`.cedar`,
  [#290](https://github.com/o3co/auth.policy-verifier/pull/290)). See
  Security.

- **`ForeignAnswer` and `CedarDecision.foreign`** (`.cedar`,
  [#287](https://github.com/o3co/auth.policy-verifier/pull/287),
  [#290](https://github.com/o3co/auth.policy-verifier/pull/290)): how an
  engine says an answer did not come from the set it loaded — a fixed label,
  `"unknown policy"`, `"unreadable policy"`, `"altered policy set"` or
  `"unverifiable policy set"`, and optionally another load's 16-hex `mark`.
  The collector fails such an answer and logs only the label and a valid
  mark. Any value but `undefined` or `null` counts as foreign.

- **Cedar is measured against Cedar** (CI,
  [#198](https://github.com/o3co/auth.policy-verifier/issues/198),
  [#281](https://github.com/o3co/auth.policy-verifier/pull/281),
  [#284](https://github.com/o3co/auth.policy-verifier/issues/284),
  [#288](https://github.com/o3co/auth.policy-verifier/pull/288)). A fixture
  corpus runs through the collector over each engine and through the official
  `cedar` CLI of that engine's Cedar — the wasm engine against
  cedar-policy-cli 4.13.0, the `http` engine against a real
  `permitio/cedar-agent:0.2.2` and cedar-policy-cli 2.5.0 — and each must
  agree on the decision, the determining policies and the erroring policies.
  Both jobs are required checks. On the corpus the two Cedars agree on all of
  those; only the wording of error messages differs.

### Changed

- **BREAKING (Cedar wasm engine): policy ids are named for their files**
  (`.cedar`, `.cedar-wasm`,
  [#280](https://github.com/o3co/auth.policy-verifier/pull/280)). The engine
  used to compile one concatenated text, so Cedar answered with positional
  ids (`policy0`). A one-policy file is now its file name without `.cedar`
  (`10-permit-eng`) — the id the `http` engine already used — the policies of
  a file with several are numbered in file order (`20-rules#1`,
  `20-rules#2`), and the inline set is `policies` (`policies#1`, …). That is
  what `CedarDecision.reason`, the evaluation-error log lines (`<id>:
  message`) and compile errors say. A numbered id shifts when a policy is
  added to, removed from or reordered in its file. Decisions on any set 0.14.0
  loaded are unchanged. New boot refusals, each naming the files: two
  policies that would share an id (`a.cedar` holding several, beside
  `a#1.cedar`), and a policy in a file named only `.cedar`. A file holding a
  template was already refused, naming the file; the message now says why (a
  template never applies, since nothing links it). Parse errors lose Cedar's
  `failed to parse policies from string:` prefix. **What to do:** update log
  filters and alerts keyed on `policyN`; keep one policy per file where an id
  must stay stable.

- **BREAKING (custom `CedarEngine` implementations): the port's answer
  contract is tighter** (`.cedar`,
  [#280](https://github.com/o3co/auth.policy-verifier/pull/280),
  [#287](https://github.com/o3co/auth.policy-verifier/pull/287)). An answer
  that is not an object, or whose `reason` or `errors` is not an array, is a
  failed call — a logged deny; 0.14.0 let an `allow` with a missing `reason`
  pass. An `allow` naming no determining policy is refused as not a decision
  (Cedar allows only on a permit), logged on the fault logger whatever
  `logEvaluationErrors` says. `reason` is read as policy ids and recorded;
  name them with `namePolicies`. The `http` engine reads a `{ policyId }`
  reason item as its id. **What to do:** an engine of your own must answer an
  object whose `reason` and `errors` are arrays, name its policies with
  `namePolicies`, and never answer `allow` with an empty `reason`.

- **Types** (`.core`,
  [#279](https://github.com/o3co/auth.policy-verifier/pull/279)).
  `ReportRuleEvaluation` is an interface with the optional
  `boundDeterminingPolicies` rather than a bare function type, and
  `RuleEvaluation` distinguishes `completed` from `failed`. Code that builds
  `{ status, revision }` with a `"completed" | "failed"` status still
  type-checks.

### Fixed

- **A request carries one entity per uid, and an entity two roles name is
  reconciled, never merged blind** (`.cedar`,
  [#282](https://github.com/o3co/auth.policy-verifier/issues/282),
  [#285](https://github.com/o3co/auth.policy-verifier/pull/285)). Through
  0.14.0 entities were built per role, so a user acting on their own record
  (principal and resource both `User::"alice"`) was refused by Cedar as a
  `duplicate entity entry` whenever either mapping described the entity,
  logged as `cedar authorization call failed`. Entities are now one set keyed
  by uid, contributed by principal, action and resource in that order, each
  with the attribute names and parent types its mapping declares. Under
  `sharedEntity = "strict"`, the default, a later role may repeat what an
  earlier one said but add nothing, and what both declare must agree;
  `"merge"` admits what only one declares. A merge is opt-in because
  resource-side facts can come from the caller: a union would let them answer
  principal reads. **BREAKING, and what to do:**
  - **Self-access, deny → allow, with no log line.** A self-access request is
    now evaluated when the resource mapping adds nothing to the shared entity,
    and allowed wherever your policies permit it. When the resource mapping
    would add or contradict something, it is refused as `not_invoked`, the log
    naming the roles, the type and the attribute, never a value. Review the
    policies that can permit a user on their own `User` record. Choose
    `"merge"` only where no caller-supplied attribute feeds the resource
    mapping.
  - A config whose `principal.type` equals its `action.type` is refused at
    boot.
  - A resource that names the request's own action (`action.type`, the action
    as its id) with a resource-mapped value is refused as `not_invoked`;
    0.14.0 evaluated it, and could allow it.
  - Membership cycles are refused before Cedar, as `not_invoked` rather than
    `failed`. Duplicate parents collapse. Values compare as Cedar compares
    them (an array as a set, an entity reference by uid). An attribute,
    context entry or config key named `__proto__` is now carried; it used to
    vanish.

- **Docs: cedar-agent 0.2.2 runs cedar-policy 2.5.0**, not 2.4 as the
  `.cedar` README said ([#284](https://github.com/o3co/auth.policy-verifier/issues/284),
  [#288](https://github.com/o3co/auth.policy-verifier/pull/288)).

## [0.14.0] - 2026-09-25

This release has breaking changes. Upgrade every
`@o3co/auth.policy-verifier.*` package together to 0.14.0, explicitly: a
caret range on 0.13.x, which is what `@o3co/create-auth-policy-verifier`
writes into a scaffolded project, does not admit 0.14.0, and each package
pins the ones it depends on exactly (`.builtins`, `.cedar` and `.server` on
`.core`; `.cedar-wasm` on `.cedar`).

### Security

- **BREAKING (agents reached through a redirect): the Cedar `http` engine
  follows no redirect, so a 3xx fails closed**
  (`@o3co/auth.policy-verifier.cedar`,
  [#270](https://github.com/o3co/auth.policy-verifier/issues/270),
  [#272](https://github.com/o3co/auth.policy-verifier/pull/272)). From 0.10.0
  through 0.13.0 neither of the engine's calls set `redirect`, so `fetch`
  followed redirects, and whatever answered at the end was taken for the
  agent. A 307 or 308 re-sent the whole authorization call — the subject's
  attributes included — to the other server and took its answer as the
  decision: with a `forbid`-everything policy loaded, the call came back
  allow. A 301, 302 or 303 turned the call into a bodyless `GET` whose answer
  became the decision. At boot a 301, 302, 307 or 308 pushed the policy set to
  the other origin and the load succeeded, and a 303 turned the load into a
  `GET` whose 2xx counted as a load without delivering the set. Both calls now
  ask for `redirect: "manual"`. A 3xx to an authorization call is a
  `CedarEngineError` — a deny with a `failed` evaluation — and a 3xx to the
  policy load fails boot at once, is not retried, and says that redirects are
  not followed. The wasm engine does no network I/O and is unaffected. **What
  to do:** a deployment whose cedar-agent is reached through a redirect now
  denies every decision, or fails to start with `answered 30x to the policy
  load instead of accepting it — redirects are not followed; set endpoint to
  the URL that answers it itself`. Point `endpoint` (or `CEDAR_ENDPOINT`) at
  the URL that answers. Where the redirect is the ingress's own — one that
  adds a trailing slash to every path, say — change the ingress to serve
  `/v1/policies` and `/v1/is_authorized` without redirecting: the engine
  appends those paths itself and drops a trailing slash from `endpoint`, so no
  `endpoint` value produces the slash-suffixed path. A `fetch` passed to
  `createCedarHttpEngine` must honour `init.redirect`.

- **BREAKING (only where a host's own collector writes `NaN`): a `NaN`
  attribute fails `AttrLiteralNotEqual` and `AttrLiteralNotIn`**
  (`.builtins`, [#254](https://github.com/o3co/auth.policy-verifier/issues/254),
  [#273](https://github.com/o3co/auth.policy-verifier/pull/273)). From 0.3.0
  through 0.13.0 both passed a `NaN` attribute against a numeric literal or
  set: `NaN !== v` holds for every `v`, and `NaN` is in no set, so a
  restriction allowed on a value that is not a number at all. Both now answer
  `false` (safe-deny), as every other attribute rule already did, and as
  construction already refuses a `NaN` literal. JSON carries no `NaN`, and the
  builtin collectors promote only finite numbers, so a deployment whose
  attributes come only from the builtins sees no difference. **What to do:**
  nothing, unless a collector of your own computes a number that can be
  `NaN`: a request it produces one for now gets a deny where it got an allow.

- **BREAKING (agents whose answers exceed 1 MiB): the Cedar `http` engine
  reads at most `maxAnswerBytes` of an answer, 1 MiB unless the collector's
  entry sets it** (`.cedar`, [#271](https://github.com/o3co/auth.policy-verifier/issues/271),
  [#274](https://github.com/o3co/auth.policy-verifier/pull/274),
  [#276](https://github.com/o3co/auth.policy-verifier/pull/276)). From 0.10.0
  through 0.13.0 an answer was read whole, bounded only by the rule deadline,
  so a faulty agent — or a proxy in front of it — streaming a large body held
  that memory for each concurrent call, and a process out of memory takes
  every route down, not only the ones Cedar gates. An answer longer than
  `maxAnswerBytes`, declared by `content-length` or found while streaming, is
  now cancelled and refused: a deny with a `failed` evaluation, logged as
  `cedar authorization call failed — denying` with the `reason` `cedar engine
  at … answered an authorization call with more than 1 MiB — refused; set
  maxAnswerBytes higher if its answers are this large` at the default; the
  message names the bound as set (`4 MiB`, `1536 bytes`). An error's body is
  read up to the smaller of `maxAnswerBytes` and 1 MiB, and past it the status
  text is its description. `content-type` is still not checked; the body is
  parsed and its shape checked. **What to do:** an answer's
  determining-policy and error lists grow with the policy set — an `Allow`
  naming 11,000 policies by ids of about a hundred characters is past 1 MiB,
  and 0.10.0 through 0.13.0 read it — so if your agent's answers can be that
  large, set `maxAnswerBytes` in the `CedarPolicyRuleCollector` entry before
  upgrading: a whole number of bytes from 1 KiB to 256 MiB, written as a
  number (`maxAnswerBytes = 4194304`) or a numeric string, which is what a
  HOCON env substitution delivers. `4 MiB` unquoted is a string, and refused.
  Otherwise nothing.

- **A Cedar agent token no longer reaches the log** (`.cedar`,
  [#271](https://github.com/o3co/auth.policy-verifier/issues/271),
  [#274](https://github.com/o3co/auth.policy-verifier/pull/274)). A token in
  `authentication` or `CEDAR_AUTHENTICATION` holding an ASCII control
  character other than a tab — a line break, a NUL, a DEL, a form feed — or a
  character above U+00FF cannot be sent as a header. From 0.10.0 through
  0.13.0 `fetch` refused it on every attempt, the load called the agent
  unreachable and retried for ten seconds, and for a line break or a NUL
  inside the token the refusal quoted the whole token — into every
  `cedar engine unreachable, retrying` warning and the boot error. The other
  refusals did not quote it. Such a token is now refused before anything is
  sent, naming where it came from (`authentication is not a valid HTTP header
  value — …`) and never its value. Whitespace around a token, which `fetch`
  trims, is still accepted. **What to do:** if boot names `authentication` or
  `CEDAR_AUTHENTICATION`, choose a token of printable characters — no control
  characters, nothing above U+00FF — and set it on both sides: `authentication`
  or `CEDAR_AUTHENTICATION` for the verifier, and `--authentication` or
  `CEDAR_AGENT_AUTHENTICATION` for the agent (the standalone template sets
  both from `CEDAR_AUTHENTICATION`). If a boot on 0.10.0 through 0.13.0
  failed as unreachable with a line break or a NUL in the token, treat that
  token as exposed wherever those logs went.

### Added

- **`maxAnswerBytes` in the `CedarPolicyRuleCollector` entry** (`.cedar`,
  [#276](https://github.com/o3co/auth.policy-verifier/pull/276)): the most
  bytes the `http` engine reads of one answer from the agent, a whole number
  from 1 KiB to 256 MiB, as a number or a numeric string (what a HOCON env
  substitution delivers); anything else refuses to start, naming the key. Absent, it is
  `CEDAR_ANSWER_MAX_BYTES` (1 MiB), which is exported
  ([#274](https://github.com/o3co/auth.policy-verifier/pull/274)). The wasm
  engine ignores it, as it ignores `endpoint`. See Security.

### Fixed

- **The Cedar `http` engine says what failed** (`.cedar`,
  [#271](https://github.com/o3co/auth.policy-verifier/issues/271),
  [#274](https://github.com/o3co/auth.policy-verifier/pull/274)). Found by
  [#269](https://github.com/o3co/auth.policy-verifier/issues/269)
  ([#272](https://github.com/o3co/auth.policy-verifier/pull/272)), which
  drives the engine through the real `fetch` against a fake cedar-agent. None
  of these failed open; each named the wrong cause.
  - An abort — the rule deadline, or the caller leaving — that lands while an
    answer's body is read now rejects with the signal's reason, as one before
    the status always did, on an answer and on an error body alike. Through
    0.13.0 it was "answered something that is not a decision" on an answer,
    and `answered <status> to an authorization call: <status text>` on an
    error body. The collector already rethrew the signal's reason whenever the
    signal had aborted, so no rule's outcome changes; a direct caller of the
    engine port now gets the reason.
  - A body that breaks off without an abort is `broke off its answer to an
    authorization call: …`, no longer "answered something that is not a
    decision".
  - A transport failure names the cause `fetch` keeps on its error —
    `connect ECONNREFUSED 127.0.0.1:8180`, `getaddrinfo ENOTFOUND …`, a TLS
    code, or each address `localhost` refused — where 0.13.0 said `fetch
    failed` for all of them, at boot and in the rule's log line.
  - A load whose deadline passes says `the request got no response before the
    deadline`, or, when an attempt before it failed, `the last got no response
    before the deadline, and the one before it failed: …`. Through 0.13.0 a
    refused agent could be reported as "reachable, but the request timed out"
    when the deadline fell on its last retry — in #271's reproduction, 48 of
    200 loads with a 50 ms load timeout and 1 ms retries; with the defaults
    (10 s and 500 ms) it is far rarer. A timeout does not show the connection
    was made, so the message no longer says it was. A `fetch` passed to
    `createCedarHttpEngine` must reject once `init.signal` aborts and fail a
    body still being read, as the platform's does.

  **What to do:** a log filter or alert written against the old wording —
  `reachable, but the request timed out`, `answered something that is not a
  decision` for a cut-off body, a line ending in `fetch failed` — needs the
  new one.

## [0.13.0] - 2026-09-24

### Security

- **BREAKING (misconfigured deployments only): a static permission list
  written as a string no longer grants every permission**
  (`@o3co/auth.policy-verifier.builtins`,
  [#264](https://github.com/o3co/auth.policy-verifier/issues/264),
  [#265](https://github.com/o3co/auth.policy-verifier/pull/265)). From 0.1.0
  through 0.12.0 `StaticPermissionCollector` copied its list with a spread, and
  a string is iterable: `permissions = "posts.*"`, written where
  `permissions = ["posts.*"]` was meant, became
  `["p","o","s","t","s",".","*"]`, and `HasPermission` reads a lone `"*"` as
  grant-all. Every subject then passed every `HasPermission` check, the ones
  `ResourceActionPermissionRuleCollector` builds included. The server's own
  config reached it: `AppConfigSchema` passes a collector entry's fields
  through unchecked, so the HOCON entry booted and every decision it granted
  logged as an ordinary allow. `permissions`, and `StaticRoleCollector`'s
  `roles`, must now be arrays. Anything else is a
  `TypeError` at construction that names the collector and the field
  (`StaticPermissionCollector: permissions must be an array (got string)`),
  and because `createApp` builds the collectors at boot, the deployment fails
  to start. What a non-array did in 0.12.0:

  | Configured | 0.12.0 | 0.13.0 |
  | --- | --- | --- |
  | `permissions`: a string containing `*` | every `HasPermission` check passes, silently | refused at boot |
  | `permissions`: a string without `*` | single-character grants — in practice a silent deny | refused at boot |
  | `permissions` or `roles`: missing, `null`, a number, an object | `collector_threw`: `500` on every decision | refused at boot |
  | `roles`: a string | ignored by `HasPermission` — a silent deny | refused at boot |

  **What to do:** write the list as a list — `permissions = ["posts.*"]` —
  and upgrade every `@o3co/auth.policy-verifier.*` package together to 0.13.0,
  explicitly: a caret range on 0.12.x, which is what
  `@o3co/create-auth-policy-verifier` writes into a scaffolded project, does
  not admit 0.13.0, and `.builtins` 0.13.0 requires `.core` 0.13.0 exactly. A deployment whose list was missing or `null`, which used
  to answer `500` on every decision, now fails at boot instead. Entries are
  still not checked, because a non-string entry grants nothing. No documented
  use is affected: the field was always typed `string[]` (`Role[]` for
  `roles`), and the only shipped example already uses an array.

### Removed

- **BREAKING: `createVerifyRouter` no longer builds an authenticator**
  (`@o3co/auth.policy-verifier.server`,
  [#259](https://github.com/o3co/auth.policy-verifier/issues/259),
  [#260](https://github.com/o3co/auth.policy-verifier/issues/260),
  [#266](https://github.com/o3co/auth.policy-verifier/pull/266)).
  `VerifyRouterConfig` loses `jwt?: VerifyRouterJwtConfig`, and
  `authenticator: TokenAuthenticator` is required, in the type and at
  construction. Through 0.12.0 the router took exactly one of the two and built
  the bearer-JWT authenticator from `jwt` itself. A config that has a `jwt` key
  now throws `createVerifyRouter: jwt is no longer accepted (#259) — pass an
  authenticator …` whatever the key's value — `jwt: undefined` left by
  spreading an old config included — and even beside an `authenticator`, so a
  JWT config is never ignored silently. A missing, `null` or malformed
  `authenticator` throws `createVerifyRouter: authenticator is required — …`.
  **What to do:** replace `createVerifyRouter({ jwt, ...rest })` with
  `createVerifyRouter({ authenticator: createTokenAuthenticator(jwt, logger),
  ...rest })`, passing the logger you give the router — or `consoleLogger`
  from `@o3co/auth.policy-verifier.core`, which is what the router used when
  given none; `createTokenAuthenticator` requires one — so that
  `jwt_token_rejected` and `jwt_verification_unavailable` reach the same sink,
  and delete any leftover `jwt` key. `createTokenAuthenticator` and
  `VerifyRouterJwtConfig` are exported as before, and `createTokenAuthenticator`
  runs the same validation the router ran on `jwt`. `createApp` already passed
  `authenticator`, so it — and every deployment configured through HOCON — is
  unaffected.

### Changed

- **The per-request decision moved out of the HTTP router**
  (`.server`, [#251](https://github.com/o3co/auth.policy-verifier/issues/251),
  [#252](https://github.com/o3co/auth.policy-verifier/pull/252)).
  `POST /verify` and each entry of `POST /verify/batch` now run one internal
  function in `packages/server/src/decision/`, which takes no Express object.
  Responses, status codes, failure categories, `verify_caller_gone`, the
  `decision` line and the counters are unchanged; the router's own suites pass
  unchanged. It is internal and exported from nowhere. Together with the moves
  below, this leaves the exported surface of all six packages as 0.12.0 had
  it — the same names, from the same package roots — apart from
  `VerifyRouterConfig` (under Removed) and the private fields of the rules and
  the static collectors (under Fixed). Nothing to do.

- **Under `credentialToCollectors: "expose"`, an authenticator that supplies
  no credential leaves `credential` off the collector context** (`.server`,
  [#252](https://github.com/o3co/auth.policy-verifier/pull/252)). In 0.12.0
  the router set the key whenever the option was on, so it could be present
  with the value `undefined`; the decision now sets it only when there is a
  value. Reachable only from a `TokenAuthenticator` written in JavaScript, or
  through a cast, since `AuthenticationResult` declares `credential: string`.
  A collector that tested `"credential" in context` now sees `false` there; one
  that reads `context.credential` sees `undefined` either way.

- **The server's contract types are declared in their own files**
  (`.server`, [#258](https://github.com/o3co/auth.policy-verifier/issues/258),
  [#259](https://github.com/o3co/auth.policy-verifier/issues/259),
  [#260](https://github.com/o3co/auth.policy-verifier/issues/260),
  [#261](https://github.com/o3co/auth.policy-verifier/pull/261),
  [#266](https://github.com/o3co/auth.policy-verifier/pull/266)). The
  authentication contract — `TokenAuthenticator`, `AuthenticationResult`,
  `TokenAuthenticatorFactory`, `TokenAuthenticatorDependencies`,
  `KeyResolver`, `KeyResolverFactory` and `ServerModuleContext` — moved from
  `jwt/` to `auth/`; the `DecisionMetrics` port, with `DecisionObservation`
  and `CollectorFailureObservation`, moved to `observability/decisionMetrics.mts`,
  apart from its prom-client implementation; and the config checks the schema
  shares with the JWT path — the HS256 rotation and JWKS URI checks,
  `checkAudienceClaim`, `DEFAULT_AUDIENCE_CLAIM`, `UNPINNED_TOKEN_TYPE` —
  moved from `jwt/` to `config/`. The package root exports every one of them
  under the same name, and it is the only entry point the package offers, so
  no import changes. Metric names, labels, types and buckets are unchanged.

- **Two runtime dependencies move, and one is an exact pin**
  ([#250](https://github.com/o3co/auth.policy-verifier/pull/250)).
  `@o3co/auth.policy-verifier.cedar-wasm` pins `@cedar-policy/cedar-wasm`
  exactly, `4.12.0` → `4.13.0`, so every deployment that evaluates Cedar in
  process runs a different Cedar engine build after this upgrade: the pin
  moves with the package. A policy's revision is computed from the policy
  files and does not change, but the evaluator's version is among the things
  that shape an answer (0.12.0, "The Cedar policy revision"): read Cedar's 4.13.0 release
  notes before upgrading a deployment that depends on edge-case evaluation
  behaviour. `@o3co/auth.policy-verifier.server` requires `zod` `^4.6.5`
  (was `^4.6.2`); an install that already resolves 4.6.5 or later sees no
  change. A project scaffolded by `@o3co/create-auth-policy-verifier` 0.13.0
  builds from a refreshed `node:26-alpine` digest
  ([#248](https://github.com/o3co/auth.policy-verifier/pull/248)).

### Fixed

- **Rules and static collectors copy their config at construction**
  (`.builtins`, [#255](https://github.com/o3co/auth.policy-verifier/issues/255),
  [#262](https://github.com/o3co/auth.policy-verifier/pull/262)). The eight
  comparison rules — `AttrLiteralEqual`, `AttrLiteralNotEqual`,
  `AttrLiteralIn`, `AttrLiteralNotIn`, `AttrLiteralCompare`, `AttrPairEqual`,
  `AttrPairNotEqual`, `AttrPairCompare`, and `AttrMatchRule` through
  `AttrPairEqual` — kept the caller's config object and read it on every
  `verify`, while `ruleType` and `message` were built once. Mutating the config
  after construction therefore changed the rule's answers — past the
  constructor's validation, so a `NaN` could get in — and left `ruleType` and
  `message` describing values the rule was no longer using.
  `StaticPermissionCollector` and `StaticRoleCollector` kept the caller's
  arrays, and roles, the same way. Each now reads, validates and copies its
  config once, and mutating it afterwards changes nothing. A host that did not
  mutate a config it had handed over sees no difference. Types only: the
  rules' `private readonly config` is replaced by private fields named `a`,
  `b`, `v` and `op`, so a subclass declaring a member of one of those names no
  longer type-checks, and a JavaScript subclass that read `this.config` finds
  it gone.

- **The documentation no longer says two collectors writing one scalar
  attribute merge last-writer-wins** (`.core`,
  [#253](https://github.com/o3co/auth.policy-verifier/pull/253),
  [#257](https://github.com/o3co/auth.policy-verifier/pull/257)). Since 0.4.0
  ([#174](https://github.com/o3co/auth.policy-verifier/issues/174)) two
  collectors writing *different* values to one non-array key throw
  `AttributeConflictError`, and the server answers `403` with
  `code: "attribute_conflict"`. `docs/extending.md` and
  `docs/extending.ja.md`, `packages/core/README.md` and `AttributePipeline`'s
  header comment (#253), and `packages/core/README.ja.md` (#257) had gone on
  describing a last-writer-wins merge. An operator who pointed two collectors
  at one scalar key on the strength of those pages has been getting denials
  the documentation called merges. The code does not change. **What to do:**
  if `attribute_conflict` lines appear in the log, give each scalar key one
  owning collector; an array-valued key still concatenates, in collector
  order.

- **`AttrMatchRule` says since when it is deprecated, not until when**
  (`.builtins`). Its JSDoc and the package README both promised its removal in
  a major version, and neither said when it was deprecated. It has been
  deprecated since 0.3.0, and while the major version is 0 a breaking change
  ships in a minor, so both now say "deprecated since v0.3" and name no
  removal version. Use `AttrPairEqual`, which it extends.

- **The documentation no longer says a scope claim with no usable list is
  treated as scopeless** (`.builtins`,
  [#263](https://github.com/o3co/auth.policy-verifier/pull/263)). The builtins
  README said `PayloadScopeCollector { claim = "scp" }` and
  `ResourceActionScopeRuleCollector { claim = "scp" }` "agree about which tokens
  are scopeless". They do not: the rule collector checks only that the claim is
  present. Under `scopeless = "skip"`, a token whose claim holds no usable
  scope list — `""`, a number — counts as scoped, gets the `HasScope` rule, and
  is denied, where the README implied it would be skipped. The code does not
  change; the README and the collector's header now say what it does. **What
  to do:** nothing, unless you counted on such tokens being skipped — 0.12.0
  denied them too.

## [0.12.0] - 2026-09-18

### Security

- **A rule's answer is a boolean, and nothing a rule reports reaches the wire
  or the audit line unchecked** (`@o3co/auth.policy-verifier.core`,
  [#244](https://github.com/o3co/auth.policy-verifier/issues/244),
  [#245](https://github.com/o3co/auth.policy-verifier/pull/245),
  [#246](https://github.com/o3co/auth.policy-verifier/pull/246)). Through
  0.11.0 `evaluate()` read whatever `verify` / `decide` returned by truthiness
  and copied it onto the outcome. For a rule authored in JavaScript that is
  fail-open — `verify: (attrs) => attrs.get("role")` passed whenever the
  attribute was set, and a synchronous rule that returned a Promise always
  passed — and it put that value on the response and the `decision` line as
  `passed`. An answer that is not a boolean is now a `TypeError` attributed to
  the rule (`rule_threw`), and the request answers `500`. The error names the
  kind of value, never the value. What that changes for an existing rule is
  under Changed.

  What a rule **reports** (below) is held to the same standard, because it is
  copied onto the decision: a status from a closed set, a revision that matches
  `POLICY_REVISION_PATTERN` (`scheme:encoded`, the OCI digest grammar) and is
  at most `POLICY_REVISION_MAX_LENGTH` (256) characters, and no key the
  contract does not name. A path, a label with spaces or policy text does not
  fit, and is refused rather than dropped — even if the rule caught the
  refusal — because a wrong audit record that looks complete is worse than a
  loud fault. Everything is read once and rebuilt from the values read, and
  `evaluate()` keeps a frozen copy, so neither an accessor that answers
  differently the second time nor a rule that reuses one object can rewrite a
  decision.

### Added

- **A decision says which policy revision was evaluated, and whether the
  evaluator ran at all** (`.core`, `.cedar`, `.cedar-wasm`, `.server`, [#244](https://github.com/o3co/auth.policy-verifier/issues/244),
  [#245](https://github.com/o3co/auth.policy-verifier/pull/245), [#246](https://github.com/o3co/auth.policy-verifier/pull/246)). After a policy update or during a rolling deployment, a
  decision's result and rule codes did not identify the policy *contents* that
  produced it: a Cedar policy keeps its id while its text changes. And every
  failing Cedar rule was the same `cedar_deny`, whether a `forbid` refused the
  request or the request never reached Cedar. A rule that fronts a policy
  evaluator now reports, per answer, the evaluation behind it, and core carries
  it onto that invocation's `RuleOutcome` as `evaluation`:

  | `evaluation` | means |
  | --- | --- |
  | `{ "status": "completed", "revision": "sha256:…" }` | the evaluator ran to an answer — a permit, a forbid, or no policy applying — against that revision, and vouches for it |
  | `{ "status": "failed", … }` | the evaluator was invoked and did not produce a clean answer: the call failed, Cedar raised evaluation errors, the engine answered from a policy set other than the one loaded, or it named no revision under `requireConfirmedRevision`. The rule failed closed; no policy produced this denial |
  | `{ "status": "not_invoked" }` | the rule failed before asking its evaluator (the request could not be built from the attributes). No revision key of either kind |
  | `"revision": null`, with `"loadedRevision": "sha256:…"` | the evaluator ran, and what it evaluated cannot be established. `loadedRevision` is what the verifier loaded at boot: worth recording, not proof of what ran |
  | absent | the rule reported nothing — a TypeScript rule has no policy source to name. Also what a deployment that has not opted in answers: absence means unknown |

  **The channel is a reporter, and the rule still answers a boolean.**
  `evaluate()` makes a `ReportRuleEvaluation` for each invocation and hands it
  in — `verify(attrs, report?)`, `decide(attrs, signal, report?)` — and the
  rule calls it at most once, before it answers. It is per invocation because
  one rule object answers concurrent decisions, and anything kept on the rule
  between them would be one decision's evaluation on another's record. It is a
  reporter rather than a richer return value because of what happens when the
  evaluator does not know about it: `{ passed, evaluation }` is an object, an
  object is truthy, and an older copy of core in a mixed install — or a
  composite rule calling `verify` itself — would read every deny as a pass. An
  evaluator that passes no reporter reads the boolean it always read and
  records no evaluation, which is what an absent `evaluation` already means.

  The reference sits on the outcome of the rule that reported it, so a decision
  made under two policy sources carries two revisions, and every entry of a
  batch carries its own. A deny made without a policy evaluation
  (`collector_timeout`, `rule_timeout`, `attribute_conflict`,
  `no_applicable_rule`) has no groups and so no evaluation. A second report in
  one invocation, a report that does not read, and a **pass** that reports its
  evaluator `failed` or `not_invoked` are refused. Core exports
  `ReportRuleEvaluation`, `RuleEvaluation`, `RuleEvaluationStatus`,
  `POLICY_REVISION_PATTERN` and `POLICY_REVISION_MAX_LENGTH`;
  `docs/extending.md` has the contract for rule authors, composite rules
  included.

- **The `decision` event carries `evaluations`** (`.server`, [#245](https://github.com/o3co/auth.policy-verifier/pull/245), [#246](https://github.com/o3co/auth.policy-verifier/pull/246)): one
  entry per reporting rule, in evaluation order —
  `{"ruleType":"cedar","code":"cedar_deny","passed":false,"evaluation":{"status":"completed","revision":"sha256:…"}}`.
  `passed` is there because a group is an OR: a rule that forbade, followed by
  one that permitted, is an allow whose line lists both, and the first is the
  revision that refused. Always on; a deployment with no policy-backed rule
  writes the line it always wrote.

- **`verify.evaluationInResponse`** (`.server`, [#245](https://github.com/o3co/auth.policy-verifier/pull/245);
  `VERIFY_EVALUATION_IN_RESPONSE` in the standalone template). `"omit"`
  (default): the response is key-for-key what it was. `"include"`: each
  outcome's `evaluation` is on the response too, for a calling service that
  records which policy revision authorized an operation. The opt-in is the
  deployment's rather than the caller's, because it tells any holder of an
  accepted token when the policy set changed and whether a denial was the
  engine failing; pair it with `http.callerAuth` where that matters. Read
  through one check shared by `AppConfigSchema` and `createVerifyRouter`, so a
  hand-built config that misspells `"include"` is refused in the schema's
  words instead of running as `"omit"`.

- **The Cedar policy revision** (`.cedar`, [#245](https://github.com/o3co/auth.policy-verifier/pull/245), [#246](https://github.com/o3co/auth.policy-verifier/pull/246)). `loadPolicySource`
  computes `PolicySource.revision` once, at boot: `sha256:` and the lowercase
  hex SHA-256 of a versioned header followed by each `*.cedar` file as two
  netstrings, `<bytes>:<name>,<bytes>:<text>,`, in load order. The same files
  give the same revision on any replica at any mount path — the directory is
  not part of it, and no path appears in a decision. An edit that keeps a
  policy's id changes it; so does a rename, because under the http engine the
  file name is the policy id. `loadPolicySource` and `computePolicyRevision`
  are exported, so CI can compute the revision of a directory and compare it
  with what production reports. It is the text as loaded that is hashed, so
  line endings (`core.autocrlf`), a byte-order mark and the Unicode
  normalization of a non-ASCII file name change it. It identifies policy
  contents only: the attribute mapping, `onNoDeterminingPolicy`, the
  evaluator's version and the attributes a request was decided over shape an
  answer too, so it is not a promise of replay.

- **The engine port says, per answer, whether the engine vouches for what it
  evaluated** (`.cedar`, `.cedar-wasm`, [#245](https://github.com/o3co/auth.policy-verifier/pull/245), [#246](https://github.com/o3co/auth.policy-verifier/pull/246)): `CedarDecision.revision`,
  and `CedarEngine.confirmsRevision` to declare it up front. The wasm engine
  vouches — the set is compiled in-process from the files that were hashed,
  under an id nothing else holds, and the revision is captured with the
  compile. The http engine cannot: cedar-agent answers
  `{ decision, diagnostics }` and does not say which policies it holds, and a
  restarted agent comes back empty, so its answers report `revision: null` with
  the digest pushed at boot as `loadedRevision`. An engine that names a
  revision other than the loaded one is answering from a policy set this
  verifier did not load; the rule fails it closed, and logs it whatever
  `logEvaluationErrors` says.

- **`requireConfirmedRevision`** on `CedarPolicyRuleCollector` (`.cedar`,
  [#245](https://github.com/o3co/auth.policy-verifier/pull/245), [#246](https://github.com/o3co/auth.policy-verifier/pull/246)), for a deployment whose audit has to name the policies behind
  every decision: an answer nobody vouched for becomes a deny, always logged,
  instead of a permit of unknown origin. Refused at boot over an engine that
  does not declare `confirmsRevision` — `engine = "http"` — because there every
  answer would be that deny. A rule asked without a reporter under this setting
  warns once: the evaluator running it predates evaluation reports, so the
  revisions being enforced are not being recorded.

- **The wire-contract fixture pins the `evaluation` envelope**
  (`tests/integration`, [#245](https://github.com/o3co/auth.policy-verifier/pull/245), [#246](https://github.com/o3co/auth.policy-verifier/pull/246)): its statuses, the key set of each shape
  and the revision grammar, in `responseEnvelopes.json`, each pinned to core's
  own constants. `WireFixtures` gains an optional `reportingEvaluation`, and
  the reference deployment runs the whole table twice — as shipped, and opted
  in — because the opt-in must change nothing but the one optional key. The
  fixture tells a client to ignore keys inside `evaluation` it does not know.

### Changed

- **BREAKING: an answer that is not a boolean is a `TypeError`** (`.core`,
  [#245](https://github.com/o3co/auth.policy-verifier/pull/245), [#246](https://github.com/o3co/auth.policy-verifier/pull/246); see Security). A JavaScript rule that returned `undefined` for
  "no", a number or a string for "yes", or a Promise from a synchronous
  `verify`, now fails the request with `500 internal_error` and a `rule_threw`
  line naming the rule. Return an actual boolean. Rules typed against `Rule` /
  `AsyncRule` already do.

- **BREAKING: `PolicyFile` gains `name` and `PolicySource` gains `revision`**
  (`.cedar`, [#245](https://github.com/o3co/auth.policy-verifier/pull/245)). Both are filled in by `loadPolicySource`; only code that
  builds a `PolicySource` by hand — a custom engine's tests — needs the two
  fields, and `computePolicyRevision(files)` supplies the second.

- **BREAKING: the wire-contract fixture's `ruleOutcome.keys` is now
  `ruleOutcome.required` + `ruleOutcome.optional`** (`tests/integration`,
  [#245](https://github.com/o3co/auth.policy-verifier/pull/245)), with `evaluation` the one optional key. A driver in another
  repository that read `ruleOutcome.keys` reads the two lists instead. Nothing
  changes on the wire unless a deployment sets `verify.evaluationInResponse =
  "include"`.

- **`evaluate()` calls `verify` with a second argument and `decide` with a
  third** (`.core`, [#246](https://github.com/o3co/auth.policy-verifier/pull/246)): the reporter above. A rule typed against `Rule` /
  `AsyncRule` is unaffected. A JavaScript rule with an optional trailing
  parameter of its own (`verify(attrs, depth = 0)`) now receives a function
  there, and a test double asserting `toHaveBeenCalledWith(attrs)` sees the
  extra argument.

- **`Decision.reason` carries `evaluation` for whoever calls `evaluate()`
  directly** (`.core`, [#245](https://github.com/o3co/auth.policy-verifier/pull/245)). The `"omit"` default lives in the server's router.
  A library consumer that forwards `reason` to its own callers now forwards
  the evaluations with it, and decides for itself whether to.

- **The rule-purity conformance suite asks a rule through `evaluate()`**
  (`tests/integration`, [#246](https://github.com/o3co/auth.policy-verifier/pull/246)), so what a report says is what core reads out of
  it — copied when the report is made. A rule that reports whichever revision
  it saw last, rewrites one object and reports it again, or reaches the
  collector's context from an accessor on its report now fails
  `describeRulePurityConformance`, and so does a rule core itself refuses.

## [0.11.0] - 2026-09-17

### Security

- **Nothing a caller or a collector wrote reaches the new failure fields or
  `/metrics`** (`@o3co/auth.policy-verifier.server`, `.core`,
  [#200](https://github.com/o3co/auth.policy-verifier/issues/200),
  [#242](https://github.com/o3co/auth.policy-verifier/pull/242)). `category`
  is an enum. The `collector` on a line or a label is the one the collector
  runner recorded for that decision, never a name read off the error, so a
  collector cannot relabel itself — or put a credential on a log line or on
  `/metrics` — by throwing a `CollectorTimeoutError` it built. A timeout
  nothing recorded is `collector: "unattributed"`. A class name is used only
  when it is an identifier of at most 64 characters, because `name` is an
  ordinary property. A rule's `ruleType` and `code` are carried only when
  identifier-shaped (a letter, then letters, digits, `_`, `.` or `-`, at most
  64 characters), because a rule collector may build rules per request from
  the claims or `context`, and are `redacted` otherwise.

  **`err` is rebuilt for core's three deny errors.** `CollectorTimeoutError`,
  `RuleTimeoutError` and `AttributeConflictError` name a collector, a rule or
  an attribute key in their message and in their own fields, which a JSON
  logger serialises, and through 0.10.0 each was logged exactly as
  constructed. Each is now logged as a fresh instance built from the
  classified collector or rule and the attribute key held to the same
  identifier shape, with a stack of its header line alone. An attribute key
  outside that shape (one carrying `:` or `/`, say) therefore reads `redacted`
  on the `attribute_conflict` line. What was thrown, and what the deny is
  routed on, is untouched. Any other error is logged as thrown, so its message
  stays its author's to keep free of the token, the claims and `context`.

- **The request id is carried only as a token** (`.server`,
  [#242](https://github.com/o3co/auth.policy-verifier/pull/242)). The
  `x-request-id` a caller sends now reaches a response header as well as the
  logs and the collectors, and protobuf.interceptors forwards an incoming id
  unchanged, so the check has to live here: 1–128 characters of
  `A-Z a-z 0-9 - _ . : + / = #` (`acceptRequestId`). That refuses whitespace
  and line breaks, a trailing one included (a forged second log line), quotes
  and braces (a forged JSON field), commas (Node joins two `x-request-id`
  headers with `, `, which is two ids, not one), `;`, `%` and anything outside
  ASCII. A refused id is not trimmed or escaped into something the caller did
  not send; it is treated exactly as a missing one. What that changes for an
  existing deployment is under Changed.

### Added

- **Failure lines say what kind of failure kept a decision from being made,
  and where** (`.server`,
  [#200](https://github.com/o3co/auth.policy-verifier/issues/200),
  [#242](https://github.com/o3co/auth.policy-verifier/pull/242)).
  `verify_internal_error` carried only `err` and `endpoint`: finding the
  failing fact source was a regex over `err.message`, no dashboard could point
  at one collector, and a `500` could not be matched to the enforcing
  service's log. Every failure line for a decision that could not be made now
  carries a `category`, the `collector` or `rule` when there is one to name,
  and `requestId` when the caller sent one the server carries:

  | Event | Answered | `category` | Also names |
  | --- | --- | --- | --- |
  | `collector_timeout` | `403 collector_timeout` | `collector_timeout` | `collector` |
  | `rule_timeout` | `403 rule_timeout` | `rule_timeout` | `rule: { ruleType, code }` |
  | `attribute_conflict` | `403 attribute_conflict` | `attribute_conflict` | — |
  | `verify_internal_error` | `500 internal_error` | `collector_threw`, `rule_threw`, `body_rejected`, `internal` | `collector` for `collector_threw`, `rule` for `rule_threw` |

  The set is closed (`FAILURE_CATEGORIES`), so filter and alert on it by
  equality. `body_rejected` is a body-parser failure the deny envelope does
  not map to a 4xx; `internal` is anything that did not come out of a
  decision's own collect or evaluation — a resource parser or authenticator
  that threw, whatever it threw. An unreachable JWKS has no category (it is
  answered `401` and logged as `jwt_verification_unavailable`), and neither
  does a Cedar engine failure (the rule answers it as a `cedar_deny` with a
  line of its own). A collector is named by its position in config and its
  class, `attribute.collectors[1] (EntitlementStoreCollector)`, or by the list
  itself (`attribute.collectors`) when the pipeline overran
  `collectorDeadlineMs`. `verify_internal_error` carries these on `/verify`,
  `/verify/batch` and the router's terminal handler. The router picks the deny
  it answers from the same classification, so the logged `category` and the
  wire `code` always agree; no decision changes. On every failure line
  `requestId` is now left out when there is no id, rather than set to
  `undefined`. What the new fields may contain is under Security. Also exports
  `FailureCategory`, `CollectorFailureCategory` and `ClassifiedFailure`.
  Written up under "Failure events" in the root and `templates/standalone`
  READMEs, in both languages.

- **`auth_collector_failures_total{collector,category}`** (`.server`,
  [#242](https://github.com/o3co/auth.policy-verifier/pull/242)). Which fact
  source is failing decisions, and how: `category` is `collector_timeout` or
  `collector_threw`, and `collector` is the name the failure line carries. It
  is incremented once for each line that reports one, so a batch in which
  three entries time out counts three and a batch that fails with a `500`
  counts one. Rule failures are not counted. The label is bounded by
  configuration, and capped at 32 distinct values (`MAX_COLLECTOR_LABELS`) as a
  backstop, after which new values read `other`, as `code` on
  `auth_denials_total` already does. The seam is the new optional
  `DecisionMetrics.observeCollectorFailure` (`CollectorFailureObservation`),
  so a `DecisionMetrics` written before it still type-checks and simply does
  not count.

- **`FailureRecord`: which collector or rule one decision's failure came
  from** (`@o3co/auth.policy-verifier.core`,
  [#242](https://github.com/o3co/auth.policy-verifier/pull/242)). The
  collector runner and `evaluate()` knew where a failure was and threw the
  error on without saying. A caller now creates one `FailureRecord` per
  decision and hands it to both collects — `collect(request, { failures })`,
  the new optional `CollectOptions` argument of `AttributePipeline.collect` and
  `RulePipeline.collect` — and to `evaluate(attrs, rules, { failures })`
  (`EvaluateOptions.failures`). `sourceOf(error)` then answers a
  `FailureSource`: `{ kind: "collector", pipeline, collector }`,
  `{ kind: "deadline", pipeline }` or `{ kind: "rule", ruleType, code }`. The
  runner and the evaluator record every failure themselves, their own timeouts
  included, and never read the source off the error. It is recorded beside the
  error, not wrapped around it: `collect` and `evaluate()` still reject with
  exactly what was thrown, so a transport that tells a deny from a fault by
  class sees no change. Nothing is kept process-wide, so concurrent decisions
  failing on one shared error object each get their own answer; within one
  decision, the first source recorded for a value wins. A rejection after the
  collector's or rule's own signal aborted — a sibling failed, the deadline
  passed, the caller left — is attributed to nobody. Written up in core's
  README, "FailureRecord". The server's router keeps one record per decision,
  and refuses to build when `evaluateOptions` carries `failures`.

- **The caller's `x-request-id` comes back on every decision-endpoint
  response** (`.server`,
  [#242](https://github.com/o3co/auth.policy-verifier/pull/242)). So that a
  denial, or a `500`, can be matched to the enforcing service's own log,
  `POST /verify` and `POST /verify/batch` set the `x-request-id` response
  header on everything they write: allow, deny, batch, the
  `400` / `401` / `413` / `415` refusals and `500`. Body and status are
  unchanged. The id is echoed only in the shape under Security — UUIDs, ULIDs,
  hex and W3C trace ids, base64 and base64url, Kong's `uuid#counter` and
  protobuf.interceptors' own `YYYYMMDDHHmmss_<16 hex>` all fit — and that
  same value is the `requestId` on the `decision` line and the failure lines,
  and the one forwarded on `CollectorContext.headers`. No id is minted when the
  caller sent none. The `http.callerAuth` gate answers before the router and
  does not echo it. Exports `acceptRequestId`, `REQUEST_ID_HEADER` and
  `MAX_REQUEST_ID_LENGTH`.

- **The wire-contract fixture pins the `x-request-id` response header**
  (`tests/integration`,
  [#242](https://github.com/o3co/auth.policy-verifier/pull/242)).
  `responseEnvelopes.json`, the table
  [o3co/protobuf.interceptors](https://github.com/o3co/protobuf.interceptors)
  implements against, gains a top-level `requestId` block — `header`,
  `maxLength` (`128`), `pattern`, `echoedOn` and `otherwise` — and its notes
  say the caller-auth gate does not echo. Every existing key is unchanged. The
  conformance suite exercises the block on the wire: the id is echoed on an
  allow, a deny, a batch, a `401` and a `400`, and on the terminal `500` where
  the adapter has a `failing` fixture; nothing is echoed when no id was sent,
  or for an id over the bound or outside the pattern, which is still decided
  rather than refused. `WireExchange` and `WireResponse` gain an optional
  `requestId` for the adapter.

### Changed

- **BREAKING: an `x-request-id` outside the accepted shape is treated as
  absent everywhere** (`.server`, #200, #242). Through 0.10.0 any non-empty
  value was logged as sent on the `decision` line and forwarded on
  `CollectorContext.headers`. A value that is not 1–128 characters of
  `A-Z a-z 0-9 - _ . : + / = #` is now neither, and is not echoed or carried
  on a failure line either. The decision is made exactly as for a request
  that sent no id: it is not a refusal, and nothing reports the drop. **Check
  the ids your enforcement layer sends against that shape**: one carrying
  whitespace, a comma, `;`, `%` or non-ASCII, or longer than 128 characters,
  loses its correlation. A request carrying two `x-request-id` headers — a
  proxy that adds its own beside the caller's, for instance — reaches the
  server as one comma-joined value and loses it the same way. A collector that
  forwards `headers["x-request-id"]` upstream already has to cope with its
  absence, for a caller that sends none, and now sees it absent for these
  requests too.

- **BREAKING (text only)**: `CollectorTimeoutError` names the collector by its
  position in config (`.core`, #200, #242). A per-collector timeout's message
  moves from `attribute collector EntitlementStoreCollector (index 1) did not
  finish within its 2000 ms budget` to `collector attribute.collectors[1]
  (EntitlementStoreCollector) did not finish within its 2000 ms budget`, and
  its `collector` field from `EntitlementStoreCollector (index 1)` to
  `attribute.collectors[1] (EntitlementStoreCollector)`, the name the failure
  lines and the counter carry. A collector wired as an object literal, formerly
  `at index 1`, is `attribute.collectors[1]`, and so is one whose class name is
  not an identifier of at most 64 characters. The pipeline deadline's message
  and every type are unchanged. **A log query, alert or code that matches the
  old message or parses `collector` must update**; matching the
  `collector_timeout` event and its `collector` field is the durable form.

- Dependencies (#241). `.server` now requires `zod ^4.6.2`.

## [0.10.0] - 2026-09-14

### Added

- **Asynchronous rules** (`@o3co/auth.policy-verifier.core`, `.server`,
  [#225](https://github.com/o3co/auth.policy-verifier/issues/225),
  [#236](https://github.com/o3co/auth.policy-verifier/pull/236)). An
  out-of-process policy engine cannot be a `Rule`: `verify` is synchronous and,
  by contract, does no I/O. `AsyncRule` — `readonly async: true` and
  `decide(attrs, signal): Promise<boolean>` — is the additive form: the same
  `ruleType` grouping, the same `code` / `message`, the same report in the
  decision's `reason`, and the same rule that the answer be a function of
  `attrs` alone (the purity conformance suite asks `decide` exactly as it asks
  `verify`). What it may do is I/O, under a deadline. `isAsyncRule` reads the
  `async` discriminant, so a `Rule` that happens to carry a `decide` method
  stays synchronous. Core also exports `AnyRule`, `RuleTimeoutError` (with
  `limit: "rule" | "deadline"` and `started`), `DEFAULT_RULE_TIMEOUT_MS`,
  `DEFAULT_EVALUATE_DEADLINE_MS`, `resolveRuleTimeoutMs` and
  `resolveEvaluateDeadlineMs`, and `EvaluateOptions` gains the optional
  `ruleTimeoutMs`, `evaluateDeadlineMs` and `signal`. Written up in
  `docs/extending.md`, "Writing an asynchronous rule". The type-level edges are
  under Changed below.

- **Rule deadlines: `verify.ruleTimeoutMs` and `verify.evaluateDeadlineMs`**
  (`.server`, `templates/standalone`,
  [#225](https://github.com/o3co/auth.policy-verifier/issues/225),
  [#234](https://github.com/o3co/auth.policy-verifier/pull/234)).
  `ruleTimeoutMs` (default 2000, env `VERIFY_RULE_TIMEOUT_MS`) bounds one
  asynchronous rule; `evaluateDeadlineMs` (default 5000, env
  `VERIFY_EVALUATE_DEADLINE_MS`) bounds all of a decision's asynchronous rules
  together, on a monotonic clock — groups run one after another, so a per-rule
  budget cannot bound the phase, the same reason `collectorDeadlineMs` sits
  beside `collectorTimeoutMs`. A rule runs under whichever ends first, and none
  starts once the phase is spent. Both are bounded 1…`MAX_TIMER_MS`, read
  through `NUMERIC_BOUNDS` at both config boundaries, and are also
  `VerifyRouterConfig.ruleTimeoutMs` / `.evaluateDeadlineMs` for a library
  consumer. They are that config's own fields: `VerifyRouterConfig.evaluateOptions`
  does not carry them, and a router handed either key there refuses to build
  rather than silently overriding it
  ([#239](https://github.com/o3co/auth.policy-verifier/pull/239)). A
  synchronous rule is not timed, so a deployment without asynchronous rules
  decides exactly as before.

- **`403 { "decision": "deny", "code": "rule_timeout" }`** (`.server`,
  [#225](https://github.com/o3co/auth.policy-verifier/issues/225),
  [#234](https://github.com/o3co/auth.policy-verifier/pull/234)). An
  asynchronous rule that overruns either deadline is a deny with its own code,
  so an operator can tell a stalled engine from a stalled collector. The
  message is the collector timeout's, `Authorization could not be decided in
  time`. An enforcement layer that switches on `code` should handle it.

- **The `CedarEngine` port** (`@o3co/auth.policy-verifier.cedar`,
  [#225](https://github.com/o3co/auth.policy-verifier/issues/225),
  [#231](https://github.com/o3co/auth.policy-verifier/pull/231),
  [#235](https://github.com/o3co/auth.policy-verifier/pull/235)). Which
  evaluator runs a Cedar policy set is now a dependency decision. `cedar` owns
  policy loading, the attribute-to-entity mapping and the rule, and hands the
  request to a registered engine: `registerCedarEngine` (called at module scope
  by the package that ships the engine), `resolveCedarEngine`,
  `registeredCedarEngines`, and the collector's optional `engine` key. Left
  absent, the first registered of `wasm`, `http` is used and the collector logs
  `cedar engine selected by default` at **warn**, listing the registered
  engines — name the engine in config. A synchronous policy set becomes a
  `Rule`, an asynchronous one an `AsyncRule`; config, mapping and the answer
  table are identical across engines. The registry lives in a process-wide
  `Symbol.for` slot, so two copies of `.cedar` in one dependency graph share
  it. For engine authors: `CedarEngine` (`name`, `readonly async: boolean`,
  `load(source, { config, logger })`), `CedarEngineLoadContext`,
  `SyncCedarPolicySet` / `AsyncCedarPolicySet` / `LoadedCedarPolicySet`,
  `CedarDecision` (diagnostics as rendered text), `CedarEngineError`, the Cedar
  JSON vocabulary (`CedarRequest`, `CedarEntity`, `CedarEntityUid`,
  `CedarValue`, `CedarContext`) and `PolicySource` / `PolicyFile`. An engine
  whose loaded set contradicts its declared `async` is refused at boot.

- **New package `@o3co/auth.policy-verifier.cedar-wasm`**
  ([#225](https://github.com/o3co/auth.policy-verifier/issues/225)). The
  in-process engine — `@cedar-policy/cedar-wasm` 4.12.0, with the per-file
  parse check, boot-time compile and messages `.cedar` used through 0.9.0 —
  registered as `"wasm"` by the side-effect import
  `import "@o3co/auth.policy-verifier.cedar-wasm";`. Exports `cedarWasmEngine`,
  `CEDAR_WASM_ENGINE_NAME` and `CedarWasmEngine`. The published set is now six
  packages; `AGENTS.md` and the `ci.yml` publish-readiness comment had said
  four, omitting `.cedar`, which has been published since 0.6.0.

- **The `http` Cedar engine** (`.cedar`,
  [#225](https://github.com/o3co/auth.policy-verifier/issues/225),
  [#230](https://github.com/o3co/auth.policy-verifier/pull/230),
  [#231](https://github.com/o3co/auth.policy-verifier/pull/231),
  [#232](https://github.com/o3co/auth.policy-verifier/pull/232),
  [#233](https://github.com/o3co/auth.policy-verifier/pull/233),
  [#235](https://github.com/o3co/auth.policy-verifier/pull/235)). A
  [cedar-agent](https://github.com/permitio/cedar-agent) over HTTP, registered
  as `"http"` by importing `.cedar`. At boot it pushes the policy set
  (`PUT /v1/policies`, one entry per file, the file name as the policy id, so
  `diagnostics.reason` names files), retrying an unreachable agent for 10 s
  (`CEDAR_LOAD_TIMEOUT_MS`) and refusing to start on a set the agent rejects;
  per decision it `POST`s `/v1/is_authorized` with the entities inline, as an
  `AsyncRule` under the rule deadlines. What it asks of a deployment:

  - **An endpoint — there is no default address.** `endpoint` in the
    collector's config, else `CEDAR_ENDPOINT`. With neither, boot fails with
    `no cedar engine endpoint is configured — set endpoint (or CEDAR_ENDPOINT)
    to run against a cedar-agent, or import
    "@o3co/auth.policy-verifier.cedar-wasm" to evaluate in-process`, before any
    request is sent. Plain `http://` is accepted for loopback hosts only.
  - **A token, outside a private network namespace.** `authentication`, else
    `CEDAR_AUTHENTICATION`, is sent verbatim as `Authorization`. An
    unauthenticated agent lets anything that reaches its port replace the
    policy set. A `401` / `403` on the push says to set `authentication` (or
    `CEDAR_AUTHENTICATION`) when no token was sent, or names where the refused
    token came from.
  - **One policy per `.cedar` file** (cedar-agent stores policies one by one)
    and **one collector per agent** (the push replaces the agent's whole set);
    every loopback spelling of a host on one port counts as one agent.
  - **`onNoDeterminingPolicy = "deny"`.** `"abstain"` is refused at boot over
    an asynchronous engine: an agent that lost its set — a restarted agent comes
    back empty — answers "no determining policy" to every request, exactly what
    a covered request that matched nothing answers, and under `"abstain"` every
    `forbid` would silently stop applying. In-process sets keep `"abstain"`.

  An unreachable agent or an answer that is not a decision is a logged deny,
  never an abstention. Diagnostics items that are not strings (Cedar 3.x+
  reports structured errors) are rendered as JSON rather than the whole answer
  being refused; a missing list is still refused. The response contract is
  cedar-agent 0.2.x's, and inline entities were confirmed against the pinned
  `permitio/cedar-agent:0.2.2`. Agent connections are not capped; cedar's
  README says how to size for that and carries a measured sizing table — on
  the test machine in-process wins outright up to a few hundred policies and
  the two cross near a thousand. Exports `cedarHttpEngine`,
  `createCedarHttpEngine`, `CedarHttpEngineOptions`, `CEDAR_HTTP_ENGINE_NAME`,
  `CEDAR_ENDPOINT_ENV`, `CEDAR_AUTHENTICATION_ENV`, `CEDAR_LOAD_TIMEOUT_MS` and
  `entityUidLiteral`.

- **A `cedar` compose profile in the standalone template**
  (`templates/standalone`,
  [#225](https://github.com/o3co/auth.policy-verifier/issues/225),
  [#230](https://github.com/o3co/auth.policy-verifier/pull/230),
  [#233](https://github.com/o3co/auth.policy-verifier/pull/233)).
  `docker compose --profile cedar up` starts `permitio/cedar-agent:0.2.2`,
  pinned by digest, in the app container's network namespace and bound to
  loopback, so nothing outside the pair can reach it. The compose file sets
  `CEDAR_ENDPOINT=${CEDAR_ENDPOINT:-http://127.0.0.1:8180}` and
  `CEDAR_AUTHENTICATION=${CEDAR_AUTHENTICATION:-}` on the app and starts the
  agent with `CEDAR_AGENT_AUTHENTICATION` from the same variable.
  **`CEDAR_AUTHENTICATION` is required under the profile** — for example
  `echo "CEDAR_AUTHENTICATION=$(openssl rand -hex 32)" >> .env`. Left unset,
  the agent refuses every call and the verifier's boot fails with `cedar
  engine at http://127.0.0.1:8180 requires a token and none was sent — set
  authentication (or CEDAR_AUTHENTICATION) to the token the agent was started
  with (401)`; a plain `docker compose up` without the profile does not need
  it. The profile does nothing until the app composes `cedarPolicyModule`.

### Changed

- **BREAKING: `evaluate()` is asynchronous** (`@o3co/auth.policy-verifier.core`,
  #225). `evaluate(attrs, rules: AnyRule[], options?)` returns
  `Promise<Decision>`. **Callers must `await` it**: TypeScript flags the old
  call, but in JavaScript it silently yields a `Promise`, whose `.decision` is
  `undefined`. Everything the decision depends on is unchanged — groups are
  asked in collection order, a group stops at its first pass, every group runs,
  and a deny names the first failing one — and a list of synchronous rules
  awaits nothing but the promise itself. There is one evaluator rather than a
  synchronous one beside an asynchronous one.

- **BREAKING: `@o3co/auth.policy-verifier.cedar` no longer bundles an
  evaluator** (#225, #230). Every `.cedar` deployment through 0.9.0 evaluated
  in-process; to keep doing so, **add `@o3co/auth.policy-verifier.cedar-wasm`
  and import it for its side effect beside `cedarPolicyModule`
  (`import "@o3co/auth.policy-verifier.cedar-wasm";`)**. That is sufficient —
  with `engine` absent, the registered `wasm` engine is preferred — but also
  set `engine = "wasm"` on the collector entry, so the config names the
  evaluator and the collector does not warn `cedar engine selected by default`.
  An upgrade that skips the import does not silently change evaluators. The collector warns
  `cedar engine selected by default` and boot fails with
  `createApp: rule.collectors[<i>] (CedarPolicyRuleCollector) failed to start:
  CedarPolicyRuleCollector: no cedar engine endpoint is configured — set
  endpoint (or CEDAR_ENDPOINT) to run against a cedar-agent, or import
  "@o3co/auth.policy-verifier.cedar-wasm" to evaluate in-process`. Two cases
  read differently. With `onNoDeterminingPolicy = "abstain"`, boot fails on the
  abstain refusal described under Added instead, which ends `Use "deny", or
  evaluate in-process: import "@o3co/auth.policy-verifier.cedar-wasm" and set
  engine = "wasm"` — for an upgrade the import is the fix, not switching to
  `"deny"` ([#239](https://github.com/o3co/auth.policy-verifier/pull/239)).
  And where `CEDAR_ENDPOINT` is already set in the environment (the standalone
  template's compose file sets it), the `http` engine is selected against that
  address. The other way forward is to run a
  cedar-agent and set `engine = "http"` (see Added).

- **BREAKING: `CedarPolicyRuleCollector`'s constructor is private**
  (`.cedar`, #225). **Use `await CedarPolicyRuleCollector.create(config,
  options?)`**, because loading a policy set may be asynchronous.
  `cedarPolicyModule` registers `create` as the factory, so a config-driven
  deployment needs no change for this.

- **BREAKING (types only)**: `RuleCollectorFactory` may return
  `Promise<RuleCollector>` (`.core`, #225). Existing factories still conform;
  **a composition root that calls a factory itself must `await` the result**.
  `createApp` awaits each rule collector factory one at a time, in config
  order, and a failure there — an unregistered name, or a factory that throws —
  now reads `createApp: rule.collectors[<i>] (<collector>) failed to start:
  <reason>`.

- **BREAKING (types only)**: `RuleCollector.collect` and `RulePipeline.collect`
  return `Promise<AnyRule[]>` (`.core`, #225). Implementations that return
  `Rule[]` still conform; **code that holds the result as `Rule[]` must widen
  it to `AnyRule[]`**, or narrow each entry with `isAsyncRule`.

- **BREAKING (types only)**: `AppConfig["verify"]` gained required
  `ruleTimeoutMs` and `evaluateDeadlineMs` on the parsed type (`.server`, #225,
  #234). Configs parsed by `AppConfigSchema` get the defaults and are
  unaffected; **a hand-built `AppConfig` literal must add both** (the defaults
  are `2000` and `5000`).

- **A caller that disconnects cancels its decision** (`.server`, #236).
  `/verify` and `/verify/batch` abort a signal when the response closes
  unfinished and hand it to both collector pipelines and to `evaluate()` —
  combined with a library consumer's `evaluateOptions.signal`, never in place
  of it. A collector or asynchronous rule that passes its `signal` to `fetch`
  stops, instead of running to its budget for an answer nobody will read; an
  attribute collector that honours `signal` therefore now sees it abort for
  this reason too. A decision abandoned this way logs `verify_caller_gone` at
  info, not `verify_internal_error`.

- **The CHANGELOG section is written at cut time** (`docs/release-policy.md`,
  `AGENTS.md`, `.github/workflows/release.yml`,
  [#229](https://github.com/o3co/auth.policy-verifier/pull/229)). R2 no
  longer has every PR append to a standing `## [Unreleased]` section: the
  release-cut PR writes the whole `## [X.Y.Z] - YYYY-MM-DD` section from
  `git log <lastTag>..HEAD` and lists that range so the reviewer can tick every
  operator-visible commit against an entry. R2 is scoped to the
  repository-level `CHANGELOG.md`, and the release workflow's error for a
  missing section now says to write it. The same policy edit as
  [o3co/auth.provider#475](https://github.com/o3co/auth.provider/issues/475).

- **The standalone template's image runs Node 26** (`templates/standalone`,
  #214). The `Dockerfile` base moves from `node:24-alpine` to
  `node:26-alpine`, still pinned by digest; an image rebuilt from the template
  runs the verifier on Node 26.

- Dependencies (#215, #216, #237). `.server` now requires `jose ^6.2.12` and
  `zod ^4.6.1`. Development moved to vitest and `@vitest/coverage-v8` 5.0.0
  (with Biome 2.5.13, `@types/node` 26.5.1 and tsx 4.23.13). vitest 5 needs
  Node 22.12, so the private workspace root, `tests/integration` and
  `templates/standalone` — and with it an app scaffolded by
  `@o3co/create-auth-policy-verifier` — declare `engines.node >= 22.12.0`;
  the published packages keep `>= 22.0.0`.

### Removed

- **`@cedar-policy/cedar-wasm` is no longer a dependency of
  `@o3co/auth.policy-verifier.cedar`** (#225). It moved to
  `@o3co/auth.policy-verifier.cedar-wasm`, so a deployment that evaluates out
  of process no longer installs the wasm module (about 12 MB) or instantiates
  it at import. What an in-process deployment must do is under Changed.

### Fixed

- **The documentation says what the code does, in both languages**
  ([#238](https://github.com/o3co/auth.policy-verifier/pull/238)). The Japanese
  READMEs and `docs/extending.ja.md` lacked 0.9.0's token authenticator and
  external-IdP material and 0.10.0's asynchronous rules, rule deadlines,
  `403 rule_timeout` step and `--profile cedar` section, and
  `packages/builtins/README.ja.md` still said `HasPermission` wildcard
  matching ignores case (it is exact and case-sensitive). In English, the root
  README gives the rule deadlines their own section instead of counting them
  among the collector bounds, `ResourceActionScopeRuleCollector`'s options list
  `claim`, and the server README's `AppConfigSchema` sketch shows
  `oauth.authenticator`, with `oauth.jwt` required only under `"jwt"`. The
  router's request flow lists body validation first — a malformed request is a
  `400` before the token is looked at, as it has been since #118 — and the
  introspection authenticator example in `docs/extending.md` sends the token
  with client authentication. A registered authenticator is handed only the
  `Authorization` header, so the docs no longer suggest it can accept a
  `cnf`-bound token by verifying possession itself. The caller-auth sections
  name protobuf.interceptors v0.3.0 (`endpoint.WithO3coHeaders`) as the version
  that sends the header, where they had said "its next release".

## [0.9.0] - 2026-09-10

### Added

- **The token authenticator is a port** (`@o3co/auth.policy-verifier.server`,
  [#219](https://github.com/o3co/auth.policy-verifier/issues/219)). Which
  authenticator establishes the subject of a decision is now a config
  decision, `oauth.authenticator`, resolved through a registry the way
  `oauth.jwt.algorithm` and `attribute.collectors[].collector` are.
  `ServerModuleContext` gains `tokenAuthenticatorRegistry`, a
  `Module<ServerModuleContext>` registers a `TokenAuthenticatorFactory` under
  its own name — an RFC 7662 introspection client for an IdP that issues
  opaque tokens, an IdP SDK's session verification, a gateway's attestation —
  and the factory receives the whole `oauth` block plus `{ logger,
  keyResolverRegistry }`. The built-in `"jwt"` entry is the default and is
  what every existing config selects, so the selection changes nothing for a
  deployed config; `createApp` registers it before any module runs, so it cannot be replaced,
  only supplemented. `oauth.jwt` is required while `"jwt"` is selected and
  refused under any other name — nobody would read it — with both boundaries
  deciding that through one shared function,
  `checkTokenAuthenticatorSelection`; another authenticator's own
  sub-block rides along on the parsed config. `createVerifyRouter` takes an
  already-built `authenticator` in place of `jwt` for a library consumer.
  Written up in `docs/extending.md`, "Writing a token authenticator". The
  type-level edges are under Changed below.

- **The built-in JWT path accepts an external IdP's token shape**
  (`@o3co/auth.policy-verifier.server`,
  [#219](https://github.com/o3co/auth.policy-verifier/issues/219)).
  `oauth.jwt.audienceClaim` (default `aud`) names the claim the audience is
  read from — `azp` for a Clerk session token, which carries no `aud` at all,
  `client_id` for a Cognito access token — and is compared against `audience`
  by jose's own rule for `aud` once the signature has verified. The check
  moves, it never goes away: `audience` stays required and a token bound to
  another app is still refused, logged as `jwt_token_rejected`. `tokenType =
  "*"` is the explicit opt-out of pinning the `typ` header, for issuers whose
  tokens carry none; the audience is then the only thing telling token kinds
  apart, which the README says how to pair it with. Both knobs are read
  through one shared function at both boundaries (`checkAudienceClaim`), with
  rows in the two-boundary parity table. The README gains "Accepting tokens
  from an external IdP" with the Clerk / Okta / Cognito shapes.

- **Claims become attributes by declaration** (`@o3co/auth.policy-verifier.builtins`,
  [#219](https://github.com/o3co/auth.policy-verifier/issues/219)). The
  builtins read three claims — `scope`, `sub`, `azp` — and an external IdP
  puts what a rule needs elsewhere. `PayloadScopeCollector` takes
  `{ claim }` (`"scp"` for Okta, `"permissions"` for Auth0) and reads either
  the space-delimited string or an array of strings; a list carrying a
  non-string asserts no capability, as a non-string `scope` never did.
  `ResourceActionScopeRuleCollector` takes the same `claim`, so the two agree
  about which tokens are scopeless under `scopeless = "skip"`. New
  `PayloadClaimAttributeCollector` promotes declared claims of the verified
  subject — the `RequestContextAttributeCollector` declaration (`{ from, to,
  type }`, dot paths) pointed at the token instead of the caller's body.
  Because its source is the signature-verified token, a mapping may land on
  core's five keys (`roles` from Clerk's `o.rol`, `permissions` from Auth0's)
  where the request-context collector refuses them; keys another package
  reserved stay refused. An exact key on the source now wins over walking the
  dots in both mapping collectors, so Auth0's namespaced
  `https://example.com/roles` is one claim rather than a path; a
  request-context field whose name itself carries a dot becomes readable the
  same way. `RequestContextAttributeMapping` / `…Type` / `…CollectorConfig`
  are now aliases of the shared `AttributeMapping` types, unchanged in shape.

### Changed

- **BREAKING (types only)**: `ServerModuleContext` gained a required
  `tokenAuthenticatorRegistry` (`@o3co/auth.policy-verifier.server`, #219).
  A context assembled outside `createApp` — a host that initializes modules
  itself — fails typecheck until it adds
  `tokenAuthenticatorRegistry: new Registry<TokenAuthenticatorFactory>()`.
  `createApp` callers are unaffected.
- **BREAKING (types only)**: `AppConfig["oauth"]["jwt"]` is optional on the
  parsed type (#219), because `oauth.jwt` is required only while
  `oauth.authenticator` is `"jwt"`. Code reading `config.oauth.jwt.<key>`
  fails typecheck; read it as `config.oauth.jwt?.<key>`, or narrow on
  `config.oauth.authenticator === "jwt"`. A hand-built config with `oauth.jwt`
  absent is now refused as *required when `oauth.authenticator` is "jwt"*
  rather than as *not a config object*.
- **`PayloadScopeCollector` reads an array-valued scope claim under the
  default `scope` too** (`@o3co/auth.policy-verifier.builtins`, #219). A token
  whose issuer emits `scope: ["a", "b"]` previously asserted no scopes at all
  and was denied by every `HasScope` rule; it now asserts `a` and `b`. A
  space-delimited string reads exactly as before.
- `RequestContextAttributeCollector` reads an exact key on `context` before
  walking a dot path (#219): a literal `"tenant.id"` field, unreachable
  before, is read, and wins when both spellings are present. Both are the
  caller's, so no trust line moves.

## [0.8.1] - 2026-09-06

### Fixed

- **The standalone template's `graceful shutdown: complete` line could say
  `reason: "drained"` next to a non-zero exit code.** When cleanup timed out or
  failed it set the exit code but not the reason, so the one line an operator
  alerts on contradicted itself. `reason` now names whatever decided the exit
  code (`cleanup-timeout` / `cleanup-failed`) and the drain outcome keeps its
  own `drain` key, so the shape stays stable and neither fact is lost. Introduced
  in 0.8.0; found reviewing the same code in
  [auth.provider#511](https://github.com/o3co/auth.provider/pull/511).

- The template's `exit` option doc said it defaults to `process.exit` after
  the default became `deferExit`.

## [0.8.0] - 2026-09-06

### Security

- The Bearer-only token authenticator rejects every token carrying `cnf`, including malformed and unsupported confirmations, before policy evaluation on both `/verify` and `/verify/batch`. Ordinary unbound Bearer tokens retain their behavior.

### Fixed

- **The standalone template's shutdown had no drain deadline.** It delegated to
  `gracefulShutdown` from `@o3co/auth.utils@0.0.4`, which called
  `server.close()` with no timeout: one stuck decision meant the process never
  exited on its own and the orchestrator's SIGKILL took it down mid-flight — the
  opposite of a graceful shutdown, arriving only under the load that produces a
  stuck request. Cleanup failures wrote to `console.error`, one bare line in a
  composition root that went to the trouble of wiring NDJSON (#107), and every
  exit was zero, so a truncated shutdown looked exactly like a clean one.

  `templates/standalone/src/shutdown.ts` now owns the behaviour, with tests as
  its contract: drain for `drainTimeoutMs` (default 10s, size it below the
  orchestrator's kill grace period), then force-close and exit non-zero; a
  `close` that reports a failure is not a clean drain; cleanup runs through the
  app logger, is itself bounded by `cleanupTimeoutMs` (defaulting to
  `drainTimeoutMs`) so a dispose that never settles cannot replace the wedge
  the deadline removed, and the process yields the loop once before exiting so
  pino's buffered destination can flush the lines that say why. `auth.provider`'s standalone template
  made the same move for the same reasons
  ([auth.provider#290](https://github.com/o3co/auth.provider/issues/290)), and
  the two composition roots stay symmetric.

### Changed

- **`@o3co/auth.utils` is no longer a dependency of this repository.** The
  server used one helper from it (`createHealthcheckRouter`) and the standalone
  template one more (`gracefulShutdown`); both now live here.

  The liveness router is the clearest case for the move. `auth.utils` defaulted
  to `/healthcheck`, and that default is exactly why this server answered on a
  different path from `auth.provider` and `auth.proxy` until 0.7.0 added the
  canonical `/_healthcheck` alongside it — a shared default each component then
  has to override is not a shared decision. Both paths and their identical
  answer are unchanged; only the code behind them moved, into
  `packages/server/src/routes/healthcheck.mts`.

## [0.7.0] - 2026-09-04

### Changed

- **Liveness is served at `GET /_healthcheck`, with `GET /healthcheck` kept as
  an alias** ([o3co/auth.provider#293](https://github.com/o3co/auth.provider/issues/293)
  item 14). `auth.provider` and `auth.proxy` answer liveness on `/_healthcheck`
  while this server answered on `/healthcheck` (the `@o3co/auth.utils`
  default), so a probe configuration had to know which component it was pointed
  at. `createApp` now mounts the healthcheck router on both paths:
  `/_healthcheck` is the canonical spelling across the stack, and `/healthcheck`
  stays as a compatibility alias so an orchestrator probe that was not updated
  does not start failing on upgrade. Both answer identically, and neither is
  gated by `http.callerAuth`.

  The standalone image's `HEALTHCHECK` and every README name `/_healthcheck` as
  the primary path and note the alias once.

- **A prerelease tag publishes under npm dist-tag `next` and as a GitHub prerelease** (#203). `release.yml`
  published every `v*` tag under npm's default `latest` and as a full GitHub
  Release, so pushing a prerelease tag (`vX.Y.Z-rc.1`) would have made the
  release candidate what `npm install @o3co/auth.policy-verifier.core` resolves
  to for every consumer. The step that already validates the tag now also
  classifies it, and the publish and both release steps read that
  classification. A final release moves `latest` forward as before.

- **`pnpm audit` runs in its own CI job, on every push and pull request and daily
  on the default branch** (#204). It was a step of `build-and-test`, the one
  required status check, so an outage of the npm audit endpoint blocked every
  merge — three consecutive failures on `ERR_SOCKET_TIMEOUT` while cutting this
  release, with no change in the pull requests themselves. A finding is still a
  red check the reviewer sees; it is no longer a merge held hostage to a
  third-party endpoint. `--prod` and the deliberate `--audit-level=low` floor
  are unchanged.

## [0.6.0] - 2026-09-03

### Added

- **`@o3co/auth.policy-verifier.cedar`** — co-resident [Cedar](https://www.cedarpolicy.com/)
  policy evaluation as an optional plugin package
  ([#185](https://github.com/o3co/auth.policy-verifier/issues/185),
  [#186](https://github.com/o3co/auth.policy-verifier/issues/186)).

  `CedarPolicyRuleCollector` compiles a `.cedar` policy set at boot (official
  `@cedar-policy/cedar-wasm`, evaluated in-process) and surfaces the whole
  set's verdict as one rule in one group, ANDed with the TypeScript groups —
  Cedar's forbid-overrides-permit semantics hold inside the group, core's
  default-deny composition across groups. Entities are synthesized per request
  from the attribute map (attributes, group membership via parents, entity
  references), so Cedar's language works against collector-gathered facts with
  no entity store to build or sync. `RequestFactsCollector` promotes
  `action` / `resourceType` / `resourceId` into attributes for the rule to
  decide over.

  Evaluation errors always deny and log, regardless of the
  `onNoDeterminingPolicy` knob: Cedar reports a policy that reads a missing
  attribute only in its diagnostics, and an erroring `forbid` stops
  forbidding — the errors check runs before the decision is trusted, so a
  typo'd attribute mapping fails closed instead of open.

  Core, builtins and the server are unchanged; nothing loads unless the
  module is imported.

## [0.5.0] - 2026-09-03

### Security

- `HasPermission` no longer lets the two halves of a single-wildcard grant
  overlap in the required permission
  ([#180](https://github.com/o3co/auth.policy-verifier/issues/180)).

  `required.startsWith(prefix) && required.endsWith(suffix)` had nothing
  stopping the halves from sharing characters, so a grant of `posts.*.read`
  matched a required permission of `posts.read` — the single `.` satisfied both
  checks at once. That is an over-grant, and it contradicted the rule's own
  contract ("the literal halves around the `*` still compare exactly"). The
  guard is one length check: each character of the required permission counts
  toward at most one half, while the wildcard itself may still match the empty
  string.

  From the same audit: malformed permission and role data never matches and
  never throws — the discipline `HasScope` already applies to non-string scope
  values. A non-array value under either attribute key, a role whose
  `permissions` is missing or not an array, and non-string entries are all
  ignored rather than half-honoured — notably, a bare string under
  `permissions` is no longer spread into characters. Before, one bad row from
  a store-backed role collector threw inside `verify` and surfaced as a 500
  deny.

- `POST /verify/batch` decides its entries in bounded lanes, at most
  `verify.batchConcurrency` at a time (default 8, new knob)
  ([#183](https://github.com/o3co/auth.policy-verifier/issues/183)).

  The collector concurrency cap (#115) is per pipeline, **per decision** — it
  never bounded the batch. The batch route started every entry under a bare
  `Promise.all`, so one request at the default `maxBatchSize` of 50 could hold
  50 × 8 collectors in flight per pipeline: for a store-backed collector
  deployment, ~800 simultaneous outbound calls from a single authenticated
  HTTP request, past any per-request rate limit in front of `/verify`. The
  per-request ceiling is now the stated product of the two caps — 8 × 8, not
  50 × 8 — and answers still come back in request order. The knob is read
  through `resolveBound` at both config boundaries like every other numeric
  knob, and the comment on `DEFAULT_COLLECTOR_CONCURRENCY` no longer claims
  the per-decision cap protects the batch.

  **The trade is wall time.** A full batch used to run every entry
  concurrently; it now runs in up to `ceil(maxBatchSize / batchConcurrency)`
  waves — with collectors near the 5 s deadline, a 50-entry batch's worst
  case moves from ~one deadline to ~seven. A caller whose HTTP timeout was
  sized to the old behaviour should either raise it or raise
  `verify.batchConcurrency`, which is exactly the knob's job.

### Fixed

- The millisecond knobs are bounded above by what a timer can hold
  ([#181](https://github.com/o3co/auth.policy-verifier/issues/181)).

  `verify.collectorTimeoutMs`, `verify.collectorDeadlineMs` and
  `oauth.jwt.jwksTimeoutMs` had a floor and no ceiling. Node stores a
  `setTimeout` delay in a signed 32-bit integer and silently clamps anything
  above 2 147 483 647 to ~1 ms — so a validated value became a ~1 ms budget,
  and every decision denied with `collector_timeout` (or every JWKS fetch
  aborted). Fail-closed, so availability rather than an authorization hole,
  but exactly the failure the two-boundary doctrine exists to prevent: *"a
  value must be refused rather than passed to a library that quietly applies
  its own default."* All three now carry `maximum: MAX_TIMER_MS` (exported
  from core) at both config boundaries, and core's own
  `resolveCollectorLimits` refuses the same ceiling for a hand-built pipeline
  that never met a config boundary.

  The boot-refusal wording for these three knobs changes accordingly, from
  "must be a positive integer number of milliseconds" to "must be an integer
  between 1 and 2147483647 milliseconds" — alerting that pattern-matches the
  old text should update.

- The wire-contract fixture names every code a deployed instance can answer
  ([#182](https://github.com/o3co/auth.policy-verifier/issues/182)).

  `responseEnvelopes.json` documents its key lists as EXHAUSTIVE — it is the
  table [o3co/protobuf.interceptors](https://github.com/o3co/protobuf.interceptors)
  implements against — but three answers a deployed instance can legally give
  were missing: `attribute_conflict` (a 403 deny code shipped in v0.4.0),
  `caller_unauthenticated` (the optional #108 caller-auth gate's 401) and
  `internal_error` / 500. The `codes` and `status` maps now carry all three,
  the conformance suite exercises the first two on the wire against the
  reference deployment (new optional `conflicting` / `failing` adapter
  fixtures), and the table notes that the caller-auth gate answers ahead of
  the pinned surface — which is why it appears in the vocabulary but never as
  a request case.

## [0.4.0] - 2026-08-29

### Security

- **BREAKING**: collectors now run under a deadline, a cancellation signal and a
  concurrency bound, and **a bound that trips denies the decision**
  ([#115](https://github.com/o3co/auth.policy-verifier/issues/115)).

  Both pipelines ran their collectors under a bare `Promise.all`. Collectors are
  the layer designed to call databases and HTTP APIs, and a `Promise.all` has no
  deadline, no cancellation and no bound on how much work it starts — so a
  single collector holding a dead socket held the authorization decision with
  it, for as long as the socket took to notice. Siblings kept running after one
  of them had already failed the request, and a dependency slowdown piled up
  unbounded in-flight work instead of shedding it. On a PDP's hot path that is
  both a latency failure and a DoS amplifier: one `POST /verify/batch` is up to
  50 decisions, each fanning out across every configured collector.

  **`CollectorContext` gained a required `signal: AbortSignal`** — the breaking
  half. It aborts when that collector overruns its budget, when the pipeline
  overruns its deadline, when a sibling has already failed the decision, or when
  the caller went away.

  *What a collector author must change:* nothing to keep compiling — a collector
  only reads the context. What you should change is to pass the signal to
  whatever the collector waits on, which is the only thing that makes
  cancellation real:

  ```diff
  -const res = await fetch(this.endpoint);
  +const res = await fetch(this.endpoint, { signal: context.signal });
  ```

  The pipeline stops waiting on a collector that ignores its signal — the bound
  does not depend on cooperation — but that collector's outbound call goes on
  running against a dependency that has already lost the request it belonged to.

  *What breaks* is code that **builds** a `CollectorContext`: a custom
  transport or interceptor, and every test fixture with a context literal. Add
  the field. A transport that has no cancellation of its own passes
  `new AbortController().signal`. Callers of `AttributePipeline.collect` /
  `RulePipeline.collect` are unaffected: those now take a `CollectorRequest` —
  the same shape *without* `signal`, since the per-collector signal is the
  pipeline's to mint. A caller with an outer deadline may still set the optional
  `signal` on the request, and the pipeline links it into its own, so aborting
  it cancels every collector in flight.

  **The bounds, and why these numbers.** All three are on by default, so a
  library consumer who configures nothing is still bounded:

  | Knob | Default | What it bounds |
  | --- | --- | --- |
  | `verify.collectorTimeoutMs` | `2000` | one collector. A healthy lookup against a dependency the deployment runs answers in single-digit milliseconds; 2s is far past "slow" and short of the timeouts callers put on `/verify` itself, so the verifier is the layer that notices — and it can name *which* collector, which a caller-side timeout never can. The budget starts when that collector starts, so queueing behind the concurrency cap does not spend it |
  | `verify.collectorDeadlineMs` | `5000` | the whole fan-out, per pipeline. A per-collector budget cannot bound a *set*: once collectors queue, enough of them each finishing just inside their own budget still adds up to a request nobody is waiting for |
  | `verify.collectorConcurrency` | `8` | collectors in flight at once, per pipeline, per decision. More than any realistic collector set, so a normal configuration still fans out in one wave and nothing about its latency changes. What it removes is the tail — dozens of collectors, or a 50-entry batch, multiplying into simultaneous outbound calls against a dependency that has just started to slow down |

  Each knob routes through `resolveBound` at both config boundaries — the schema
  for config files, `createApp` for the hand-built configs it also accepts —
  with one spec table in `config/bounds.mts`, per AGENTS.md "Two-Boundary Config
  Validation". The defaults themselves are `packages/core`'s and are re-exported
  by `config/defaults.mts` rather than restated, so the config file's default and
  the pipeline's cannot drift. `0` is refused for all three: a zero timeout
  cancels every collector before it can answer, and a zero concurrency is a
  fan-out that starts nothing and resolves with no attributes and no rules — a
  fail-open dressed as a setting. The shipped `templates/standalone` config
  writes all three out with their `VERIFY_COLLECTOR_*` env substitutions, beside
  the `#118` limits.

  **A note on the `verify` block's own default, because this nearly went wrong.**
  The block carries a `.default(() => ({…}))`, and zod takes that object
  *verbatim* — it never parses it back through the shape. A knob added to the
  shape but not to that literal is therefore `undefined` for every config that
  omits the `verify` block entirely, which is the ordinary deployment shape,
  since an overlay config repeats only the sections it changes. Nothing throws;
  the bound simply stops existing. #115 and #118 both added knobs here and landed
  a day apart, so the second merge could have looked clean and silently dropped
  the first's defaults. It is now asserted instead of reviewed: the two
  productions of the block — present-and-empty (which runs the shape's per-key
  defaults) and absent (which takes the literal) — must be deeply equal, so a
  future knob added to one and not the other fails without anyone remembering to
  extend a list. `loadConfig.test.mts` proves the same end-to-end through the
  real HOCON loader, on a config directory with no `verify` block at all.

  **A collector whose decision is already lost is never invoked.** Not started
  and then cancelled — not started. Handing a collector an aborted signal and
  relying on it to notice is a different thing: the documented way to use the
  signal is to pass it to `fetch`, so a collector that does not check
  `signal.aborted` before its first `await` has already put the request on the
  wire. That is an outbound call for an answer nobody will read, usually against
  the very dependency whose slowness ended the decision. The check sits at the
  point of invocation rather than in the loop above it, so it holds however the
  fan-out is driven, and the failure it raises is the *set's* reason — the
  deadline, a sibling's error, the caller leaving — never a timeout attributed to
  a collector that never ran and never overran anything.

  **Fail closed: a timeout denies, and can never allow.** The pipeline throws
  `CollectorTimeoutError` and returns nothing at all — never the results that
  arrived in time. That is the whole design decision. Partial attributes merely
  weaken a rule's inputs, but partial rules weaken the *policy*, and an empty
  rule set is an **allow** wherever `rule.onEmptyRuleSet = "allow"` is set. So
  the evaluator is never reached: `routes/verify.mts` catches the error and
  builds the deny itself — `403`, `code: "collector_timeout"`, empty
  `reason.groups` — which means there is no code path on which a timeout can
  become a permit. Pinned by `createApp — a stalled collector denies (#115)`,
  which asserts a deployment that *does* allow an empty rule set still denies a
  stalled one.

  It is a deny and not a `5xx` on purpose: a 5xx invites the enforcement layer
  to retry the same stalled dependency, or to conclude the PDP is down and apply
  a fallback nobody in this repo wrote. The wire message names no collector and
  no bound — that reaches the caller, and the collector set is deployment
  topology; the detail goes to the `collector_timeout` log line. The decision
  still emits its `decision` audit line and increments the deny counters, so a
  timeout is visible as what it is rather than disappearing into the 500 rate.
  In a batch the bound is per decision: one entry timing out denies that entry
  and leaves the rest decided.

  **Rule purity is unchanged in strength.** The signal lands on the very object
  `describeRulePurityConformance` revokes, and it is the first context field a
  collector is *meant* to hold live — but only for the length of `collect`.
  `aborted` moves on its own, so a rule that carried a signal into `verify`
  would not be a function of `attrs`, and the suite revokes it exactly as it
  revokes `ctx.resource`. What had to change is the mechanism, not the check: an
  `AbortSignal` cannot be wrapped in a `Proxy` — its members are brand-checked
  against the receiver, so a proxied signal throws on `addEventListener`,
  `AbortSignal.any` and `fetch`, and the harness would have begun failing honest
  collectors for an artefact of its own. The view is now a real signal minted by
  `AbortSignal.any` (linked to the case's own, so cancellation still propagates),
  and revoking shadows its members with accessors throwing the same `TypeError` a
  revoked proxy throws. Both halves are pinned: a rule holding the signal is
  rejected, and a collector using it in every legitimate way passes.

- **BREAKING**: `/verify` and `/verify/batch` now hold the request body to
  stated limits, refuse unknown properties and whitespace, and **validate the
  body before verifying the token**
  ([#118](https://github.com/o3co/auth.policy-verifier/issues/118)).

  Input validation was thin: Express's unstated 100 KB JSON default, and a
  check that `resource` and `action` were non-empty strings. A whitespace-only
  value passed, `context` could be arbitrarily wide and deep, unknown
  properties rode along in silence — and the expensive half of the request, JWT
  verification, ran first, so an unauthenticated caller could spend it on a body
  that was never usable.

  **The limits**, each a numeric knob on the `verify` config block, read through
  the same `resolveBound` at both boundaries (#157) and settable from the
  environment:

  | Key | Env | Default | Bounds |
  | --- | --- | --- | --- |
  | `verify.maxBodyBytes` | `VERIFY_MAX_BODY_BYTES` | `65536` (64 KiB) | the `limit` on `express.json()` |
  | `verify.maxResourceLength` | `VERIFY_MAX_RESOURCE_LENGTH` | `512` | characters in `resource` |
  | `verify.maxActionLength` | `VERIFY_MAX_ACTION_LENGTH` | `64` | characters in `action` |
  | `verify.maxContextEntries` | `VERIFY_MAX_CONTEXT_ENTRIES` | `64` | properties + array elements in the whole `context` tree |
  | `verify.maxContextValueLength` | `VERIFY_MAX_CONTEXT_VALUE_LENGTH` | `1024` | characters in any `context` string, keys included |

  `maxBodyBytes` is below Express's old default, so it is a tightening, and it
  is the outer envelope: it binds first on a large batch, because the per-field
  limits bound *one* entry rather than N of them. A deployment sending wide
  contexts across a full 50-entry batch raises it.

  `maxContextEntries` counts every property and every array element at every
  depth, so nesting is **bounded rather than forbidden** —
  `RequestContextAttributeCollector` reads dot paths such as `tenant.id`, and a
  flat-only rule would have broken a documented feature. Since each level of
  nesting costs at least one entry, it bounds the depth too, which is why there
  is no separate depth knob.

  **Whitespace is refused, not trimmed**, in `resource` and `action` alike —
  the doctrine the resource grammar already applies (#117), extended to `action`
  and to a deployment that registered its own `ResourceParser`. Both are
  concatenated into the `{action}:{resourceType}` scope an issuer has to have
  granted, and RFC 6749 §3.3 makes space the delimiter between scope values, so
  a value carrying whitespace names something no issuer could grant. Trimming
  would make `"read "` and `"read"` one action here while a collector reading
  the raw string still saw two.

  **Unknown properties are refused.**
  `{"resource": "project:1", "action": "read", "subject": "admin"}` is now
  `400 invalid_request` rather than a decision with `subject` quietly dropped.
  The subject comes from the verified token and never from the body; a caller
  who sent one was being told nothing while believing it had been honoured. The same applies to a misspelled `contxt`, and to anything beside
  `decisions` on a batch body.

  **The ordering change, which is the wire-visible one.** The body is validated
  first, so a malformed request is answered `400` whether or not a token was
  presented:

  | Request | Before | After |
  | --- | --- | --- |
  | malformed body, no token | `401 missing_token` | `400 invalid_request` |
  | malformed body, bad token | `401 invalid_token` | `400 invalid_request` |
  | well-formed body, no/bad token | `401` | `401` (unchanged) |
  | body over the size limit | Express HTML `413` | `413 payload_too_large` (deny envelope) |
  | malformed JSON | Express HTML `400` | `400 invalid_request` (deny envelope) |
  | unreadable content type / charset | Express HTML `415` | `415 unsupported_media_type` (deny envelope) |

  It is the order the costs argue for: the body checks are bounded by the limits
  above, while verifying a token is the half that can reach the network — an
  attacker-chosen `kid` sends the JWKS path to the provider, and an HS256
  rotation tries every configured secret. What it costs is that an anonymous
  caller now learns whether a body was well-formed, the resource grammar
  included. `http.callerAuth` (#108) is the gate for a deployment that must not
  disclose even that, and it is **unchanged**: it still runs ahead of this
  router and ahead of `express.json()`, so a rejected caller is still answered
  before a body is parsed at all.

  **A terminal error handler** now turns a body-parser failure into the deny
  envelope instead of Express's default HTML page, which could also carry a
  stack trace outside production:

  ```json
  {"decision": "deny", "code": "invalid_request", "message": "Request body is not valid JSON"}
  ```

  That example is the response body verbatim, and it is the same line the two
  READMEs carry — `verifyInputValidation.test.mts` asserts it appears in all
  three and parses to what the endpoint emits, so no copy can drift from the
  code or from the others.
  The handler is mounted on the router, so a consumer mounting
  `createVerifyRouter` on their own app gets it without wiring anything. This
  covers item 6 of
  [#126](https://github.com/o3co/auth.policy-verifier/issues/126) in full,
  including its "whitespace-only `resource`" sibling, item 7. Neither message
  echoes the body: a parse failure is reported as a parse failure, not by
  quoting the bytes that caused it, and the unknown-property message bounds the
  names it shows.

  **Operator migration.** No configuration key is required, and every default is
  generous for a real caller: `project:1` / `read` and a handful of context
  fields are far inside all five. Callers to check are the ones sending bodies
  over 64 KiB, whitespace in `resource` or `action`, extra properties beside
  `resource` / `action` / `context`, or `context` objects with more than 64
  entries or strings over 1 KiB — and any client that special-cased the `401`
  it used to get for a malformed unauthenticated request.

- **BREAKING**: `CollectorContext.requestContext` is now an opaque
  `UntrustedRequestContext` instead of a `Record<string, unknown>`, so
  caller-supplied request data cannot be read without saying that is what it is
  ([#123](https://github.com/o3co/auth.policy-verifier/issues/123)).

  The request body's `context` is forwarded verbatim to every collector, and it
  arrived shaped exactly like the claim set beside it. A collector promoting
  `requestContext.role` into `ATTR_ROLES` is one line, indistinguishable at a
  glance from the line promoting `payload.sub` — and it hands any token holder
  the authorization input for its own request. Nothing in the type system marked
  the difference between "the issuer signed this" and "the caller typed this".

  Now the type marks it. `requestContext` carries its record behind a private
  symbol, which makes property access a compile error and leaves exactly one way
  in — `readUntrustedRequestContext(...)`, named for what it hands back. The
  brand is not a validation step and does not decide what a deployment may
  trust; it makes the trust level of every read visible at the line that reads
  it, and in review.

  **What a collector author must change** — every collector or rule collector
  that touches `requestContext`, one line each:

  ```diff
  -const v = context.requestContext?.subscriber_did;
  +const v = readUntrustedRequestContext(context.requestContext)?.subscriber_did;
  ```

  `readUntrustedRequestContext` is exported from
  `@o3co/auth.policy-verifier.core` and returns `Record<string, unknown> |
  undefined`, so an existing `?.` chain and the narrowing after it are unchanged
  — only the access is. Collectors that never read `requestContext` need no
  change, and no configuration key moves. `RequestContextAttributeCollector` in
  `builtins` is already updated, so a deployment that promotes context fields
  through config sees nothing at all.

  **A transport that builds a `CollectorContext` by hand** — a custom
  interceptor, or a test fixture — marks the record on the way in with
  `markUntrustedRequestContext(raw)`, which is the only thing that mints the
  brand. This repo's verify route does it for the HTTP body; a raw object no
  longer type-checks as a `requestContext`, which is what stops one reaching
  collectors unmarked.

  The seal is a runtime one as well: the payload hangs off a symbol key, so a
  serializer walking a `CollectorContext` — an audit line, a debug dump —
  cannot copy the caller's data out of it by accident.

  **Not changed, deliberately:** nothing validates or allowlists context keys at
  the framework level. Which fields a deployment may trust is not something the
  framework can know, and `RequestContextAttributeCollector` already offers the
  declared-allowlist shape for operators who want one.

- **BREAKING**: an HS256 secret must now carry at least **32 bytes (256 bits)**
  of key material
  ([#114](https://github.com/o3co/auth.policy-verifier/issues/114)). The only
  check before this was non-emptiness, so `OAUTH_JWT_SECRET=s` booted a
  verifier, and the shipped examples used values like `secret` and
  `your-secret`. HS256 is this project's default algorithm and it is symmetric:
  the value that verifies a token is the value that signs one, so guessing it
  is not read access to tokens, it is the ability to **mint** them for any
  subject. RFC 7518 §3.2 requires a key at least as wide as the hash output,
  and auth.provider holds the same shared value to the same floor
  ([auth.provider#282](https://github.com/o3co/auth.provider/issues/282)) — a
  floor that either side applies alone is a floor neither side has.

  **How it is measured.** On the **decoded** material, at the smallest
  plausible reading — the one an attacker gets to use. `openssl rand -hex 16`
  produces a 32-*character* value carrying 16 *bytes*, and counting characters
  would wave through a key of half the intended strength:

  | Value | Reads as | Verdict |
  | --- | --- | --- |
  | 64 hex characters (`openssl rand -hex 32`) | 32 bytes | passes |
  | 32 hex characters (`openssl rand -hex 16`) | 16 bytes | refused |
  | 43 base64 characters + `=` (`openssl rand -base64 32`) | 32 bytes | passes |
  | 32 random alphanumerics | 24 bytes — a base64 body | refused |
  | 32-character passphrase containing punctuation | 32 bytes | passes |

  Rejecting 32 alphanumerics is deliberate, not an artefact: 62 possibilities
  per character is ~5.95 bits, not 8, so such a value really does carry only
  ~190 bits. A value that is not a valid encoding — including a passphrase that
  merely ends in `=` — is measured on its raw UTF-8 length rather than being
  trimmed into a "base64 body" and scored short. What the check cannot see is
  structure: a 40-character English sentence measures 40 bytes and carries far
  less, so generate the secret randomly. This is a floor on key length, not a
  review.

  **One rule over every secret.** The floor applies to `oauth.jwt.secret` and
  to every entry of `oauth.jwt.previousSecrets` (the HS256 rotation added in
  [#112](https://github.com/o3co/auth.policy-verifier/issues/112)) in a single
  check, because they are the same kind of value: a retired secret is a live
  verification key for its whole overlap window, so it can mint tokens exactly
  as the current one can. Splitting the check would have left one of them the
  laxer half.

  Both boundaries enforce it, as with the JWKS transport check: `AppConfigSchema`
  rejects a short secret at config-parse time — so the deployment fails at boot,
  where an operator sees it — and the HS256 `KeyResolverFactory` repeats the
  check for hand-built configs that never met the schema. `insecure-decode`
  mode is unaffected: it uses no key material at all. `createVerifyRouter`
  takes key material directly rather than a config, and does not apply the
  floor; a consumer wiring a `KeyObject` by hand owns that check.

  The failure names the key the operator wrote and never echoes the value —
  these messages reach stdout, container logs and pasted bug reports:

  ```
  oauth.jwt.secret must carry at least 32 bytes (256 bits) of key material,
  but carries 11 — generate one with `openssl rand -hex 32`. Hex and base64
  values are measured on their DECODED length, so a 32-character hex string
  counts as only 16 bytes.
  ```

  **Operator migration** — every HS256 deployment whose secret is under the
  floor stops booting, which is the point:

  1. **Generate a conforming secret** and give the *same* value to
     auth.provider, which signs with it:

     ```bash
     OAUTH_JWT_SECRET=$(openssl rand -hex 32)     # or: openssl rand -base64 32
     ```

     Do not shorten it to fit an existing secret store field, and do not reuse
     a password. `openssl rand -hex 16` is **not** enough — that is 16 bytes.
  2. **Rotate rather than cut over**, if tokens are in flight. Changing the
     secret invalidates every token signed with the old one, so use the
     `previousSecrets` overlap window documented in the README's *Rotating the
     HS256 secret*: stage the new secret on the verifier first, move the
     provider, then demote the old secret with an `expiresAt` of your
     access-token TTL plus a buffer. Note the retired secret must itself clear
     the floor — a rotation *away from* a weak secret needs the old value
     dropped outright, and the outage that implies is bounded by the token TTL.
  3. **Or move off HS256.** With a symmetric algorithm every relying party
     holds a token-forging key. `algorithm = "RS256" | "ES256" | "EdDSA"` with
     `jwksUri` lets this verifier hold only a public key; auth.provider
     publishes the JWKS.
  4. **Update fixtures and scripts** that mint tokens with a short shared
     secret — they now fail at boot rather than at verification.
- **BREAKING**: a bearer token must now carry `exp` **and** `iat`, and is
  refused if it does not
  ([#110](https://github.com/o3co/auth.policy-verifier/issues/110)). jose
  enforces `exp` and `nbf` only when they are present, and nothing bounded a
  token's age, so a token minted — or forged — without `exp` was accepted
  forever. A fail-closed authorization service must not depend on the issuer's
  discipline for expiry.

  Both enforcement paths changed, which is the substance of the fix. The
  verifying path passes jose `requiredClaims: ["exp"]`, `maxTokenAge` and
  `clockTolerance`; the decode-only path (`oauth.jwt.mode = "insecure-decode"`)
  restates all three by hand in `assertTimeClaims`, because it has no key
  material and therefore no jose claim verification to inherit. A change
  threaded only into `jwtVerify` would have left decode-only deployments
  accepting the very token this issue is about — the two paths are held to the
  identical outcome by the `token-expiry` conformance suite, which runs against
  both.

  Two new keys, both of which apply in **every** mode:

  - `oauth.jwt.maxTokenAgeSeconds` (default `86400`, env
    `OAUTH_JWT_MAX_TOKEN_AGE_SECONDS`) — ceiling on `now - iat`. This is what
    refuses an ancient-but-unexpired token: an `exp` the issuer set years out
    no longer outlives the ceiling. Setting it is what makes `iat` required.
    Positive whole seconds; there is deliberately no "off" value, since a
    switch that removes the ceiling is the failure this closes.
  - `oauth.jwt.clockToleranceSeconds` (default `0`, env
    `OAUTH_JWT_CLOCK_TOLERANCE_SECONDS`) — skew allowance applied to `exp`,
    `nbf` and the age ceiling alike. Bounded to `0`–`300`: tolerance lengthens
    the accepted life of every token the deployment sees, so an unbounded knob
    is a way to spell "expiry optional" without writing it down. `60` matches
    the skew auth.provider allows and is the value to reach for when the issuer
    and the verifier keep separate clocks.

  `exp` itself has no knob. RFC 9068 §2.2 requires both claims of an access
  token, so a conforming issuer needs no change.

  **Operator migration** — a deployment breaks only if something presents a
  token with no `exp` or no `iat`, or one older than a day:

  - **Check the issuer first.** auth.provider stamps `iat` unconditionally and
    `exp` whenever `oauth.accessToken.expiresIn` is set (default `3600`), so a
    verifier paired with it needs nothing. A hand-rolled minting path that
    omitted `expiresIn` must start setting it — that path was producing
    permanent credentials.
  - **Long-lived tokens**: raise `maxTokenAgeSeconds` to cover the longest
    lifetime the issuer actually mints (`OAUTH_JWT_MAX_TOKEN_AGE_SECONDS`). It
    is a ceiling, not a session policy — set it to a real number rather than
    something enormous, or the ceiling stops meaning anything.
  - **Separate clocks**: if tokens start failing right at the boundary, set
    `clockToleranceSeconds = 60` rather than widening `maxTokenAgeSeconds`.
  - **Test fixtures and scripts** that minted tokens without an expiry now get
    `401 invalid_token`. Add an expiry; do not reach for the tolerance knob.

  Rejections log `jwt_token_rejected` at warn as before, with
  `err.code` naming which check failed — `ERR_JWT_CLAIM_VALIDATION_FAILED`
  (with `claim` `exp` or `iat`, reason `missing`) for an absent claim, and
  `ERR_JWT_EXPIRED` for one that expired or was issued too long ago.
- **BREAKING**: `oauth.jwt.jwksUri` must now be an `https://` URL
  ([#109](https://github.com/o3co/auth.policy-verifier/issues/109)). Plaintext
  `http://` is accepted **only** for loopback hosts — `localhost`,
  `127.0.0.0/8`, `[::1]` — and every other scheme (`file:`, `ftp:`, …) is
  refused outright. A URI that fails the check is rejected at config-parse
  time, so the deployment fails at boot instead of at the first request that
  misses the key cache. The built-in RS256/ES256/EdDSA key resolvers repeat the
  check when they build the key set, so a hand-built config that never went
  through `AppConfigSchema` still fails inside `createApp` rather than serving.

  Rationale: every key the JWKS endpoint serves can verify tokens the
  deployment accepts, so the endpoint's identity is the entire trust anchor and
  TLS server authentication is what establishes it. Over plaintext, anyone on
  the network path (or holding a DNS answer) substitutes their own signing key
  and mints tokens that verify — a full authorization bypass. A loopback
  address has no network path to sit on, which is why the development carve-out
  is safe; a host reached by container or DNS name is not loopback.

  Operator migration — a config that boots today and stops booting after this
  release is one with a routable plaintext JWKS URI, e.g. the
  `http://auth-provider:3000/.well-known/jwks.json` the README used to
  recommend. Either:
  - put a TLS terminator in front of the provider and switch the URI to
    `https://` (the README's `Connecting to auth.provider` section now shows
    this), or
  - drop the JWKS entirely and hand the verifier the provider's public key
    directly with `oauth.jwt.publicKey` / `publicKeyPath`, or
  - if the provider genuinely runs on the same host, address it as
    `http://127.0.0.1:<port>/...` rather than by service name.

  The error names the key and the rejected value:
  `jwksUri must use https; http is accepted only for loopback hosts
  (localhost, 127.0.0.0/8, [::1]), got "http://auth-provider:3000/..."`.
- **BREAKING**: `http.hostname` now defaults to `127.0.0.1` instead of `0.0.0.0`
  ([#108](https://github.com/o3co/auth.policy-verifier/issues/108)). `/verify`
  answers with an authorization decision, so a port anyone can route to is a
  decision oracle — a probe of which tokens, scopes and resources a deployment
  accepts, and an unauthenticated compute sink while it is at it. The subject
  JWT establishes who a decision is *about*, never which service supplied
  `resource` / `action` / `context`. The sidecar deployment this project targets
  needs loopback only, so binding every interface is now an opt-in.

  **Operator migration** — a deployment that must be reachable from another host
  or container has to say so explicitly, or it will start refusing connections
  it used to accept:

  - HOCON: `http.hostname = "0.0.0.0"`
  - Env: `HTTP_HOSTNAME=0.0.0.0`
  - Docker/Kubernetes: **every** containerised deployment needs this — inside a
    container, loopback means reachable from nothing, so a published port or
    Service simply never connects. The standalone template's
    `docker-compose.yml` now sets `HTTP_HOSTNAME=0.0.0.0` for exactly this reason.
  - A deployment already pinning `http.hostname` (in `application.conf`, an env
    overlay, or `HTTP_HOSTNAME`) is unaffected.
  - Pair the opt-in with `http.callerAuth.token` below: past the loopback
    boundary, anyone who can reach the port can ask for decisions. `createApp`
    logs `unauthenticated_non_loopback_bind` at warn when it sees a non-loopback
    bind with no caller authentication configured.

- `qs` and `body-parser` are pinned above two advisories that the new
  `pnpm audit --prod --audit-level=low` gate refuses:
  [GHSA-q8mj-m7cp-5q26](https://github.com/advisories/GHSA-q8mj-m7cp-5q26) (a
  remotely triggerable `qs.stringify` DoS) and
  [GHSA-v422-hmwv-36x6](https://github.com/advisories/GHSA-v422-hmwv-36x6)
  (`body-parser` silently disabling size enforcement when given an invalid
  limit). Both reach this workspace only through `express`, a production
  dependency of `@o3co/auth.policy-verifier.server`.

  This was a stale lockfile rather than an exposure for consumers:
  `express@5.2.1` asks for `qs@^6.14.0` and `body-parser@^2.2.1`, both of which
  admit the patched releases, so an install resolving today already floats to
  them — but `pnpm-lock.yaml` had pinned `qs@6.15.0` and `body-parser@2.2.2`.
  The `overrides` block added to `pnpm-workspace.yaml` scopes each entry to the
  vulnerable range, so it lapses on its own once `express` requires a fixed
  version instead of holding the floor down indefinitely.

- **BREAKING**: an empty rule set is now a **deny**, not an allow
  ([#104](https://github.com/o3co/auth.policy-verifier/issues/104)).

  `evaluate` returned `{ decision: "allow" }` whenever no rule was collected, so
  a scope-only pipeline allowed any validly-signed token that carried no `scope`
  claim — for every resource and every action. The paired provider mints exactly
  such tokens (id_tokens among them), so this was reachable with a credential a
  deployment hands out by design. `evaluate` now denies an empty rule set with
  `no_applicable_rule`; `EvaluateOptions.onEmptyRuleSet: "allow"` is the explicit
  opt-out, surfaced as `rule.onEmptyRuleSet` in the server config.

  Paired with it, `ResourceActionScopeRuleCollector` no longer stays silent on a
  scopeless token: it emits its `HasScope` rule regardless, `scopeless` defaulting
  to `"deny"`. Emitting nothing was the other half of the same hole — a permissive
  absence, which is the shape this release spent several changes eliminating.
  Pipelines that genuinely serve scopeless flows (DID grants) opt out with
  `{ scopeless: "skip" }`, which is only safe when another rule group decides,
  since an empty rule set is now a deny. `createApp` also fails at boot when no
  rule collector is configured at all — such a pipeline can never authorize
  anything.

  **This is the most consequential semantic change in 0.4.0.** A deployment that
  relied on the old fall-through (knowingly or not) starts denying at upgrade.
  Set `rule.onEmptyRuleSet = "allow"` to keep the previous behaviour, and treat
  needing it as a finding.

- **BREAKING**: `iss`, `aud` and the `typ` header are validated, per RFC 9068 §4
  ([#105](https://github.com/o3co/auth.policy-verifier/issues/105)).

  `jwtVerify` was called with `{ algorithms }` alone, so acceptance rested on the
  signature and `exp`. The paired provider signs access tokens, id_tokens
  (`id+jwt`), refresh tokens (`rt+jwt`, which carry `scope`) and logout tokens
  with one key, and neighbouring services share issuers — so a caller could
  present any of those, or a token minted for another audience, and have it flow
  into rule evaluation. `createVerifyRouter` now checks `iss` against `issuer`,
  `aud` against `audience`, and the `typ` header against `tokenType`.

  A 0.3.1 configuration that verified signatures only will **fail at boot** until
  it declares the issuer and audience it accepts.

- The rejection log no longer carries the token's claim set.

  `jwt_token_rejected` logged the jose error object. `JWTExpired` and
  `JWTClaimValidationFailed` are thrown *after* the signature verifies, and jose
  hangs the entire decoded token off each one as an own `payload` property — so
  every expired token wrote its whole claim set (`sub`, `email`, group
  membership, any custom claim the issuer mints) into the log. Expiry is routine
  traffic, not an incident, so this was a steady stream of other people's data
  into the log aggregator, and a token minted for a *different* audience leaked
  its claims here too.

  The line now carries a projection — `name`, `message`, and jose's `code` /
  `claim` — which is what tells `ERR_JWT_EXPIRED` from a signature failure or an
  `iss` mismatch, without quoting any value. This restores the rule
  `observability/decisionEvent.mts` already states for the decision line: a claim
  set is not needed to explain an outcome. Introduced during this release cycle,
  so no released version shipped it.

### Added

- **`POST /verify/batch` — many decisions in one request**
  ([#124](https://github.com/o3co/auth.policy-verifier/issues/124)). Body
  `{ decisions: [{ resource, action, context? }, …] }`, answered as
  `200 { decisions: DecisionResponse[] }` in request order. The `200` is about
  the batch being decided, not about any entry being allowed — each entry
  carries its own `decision`, and a batch of denies is still a `200`. Entry
  count is bounded by `verify.maxBatchSize`
  ([#157](https://github.com/o3co/auth.policy-verifier/issues/157)); an
  oversized batch is refused rather than trimmed.

  The same change thickened the single-decision contract that the batch entries
  reuse: `reason.groups[]` structured reasons — renamed and extended under
  *Changed*, below — and a request-context collector.

- **A wire-contract conformance suite, so "drop-in replaceable behind
  `VerifierEndpoint`" is a claim this repository can fail**
  ([#125](https://github.com/o3co/auth.policy-verifier/issues/125)). The
  interface an enforcement layer codes against lives in
  [protobuf.interceptors](https://github.com/o3co/protobuf.interceptors), so
  nothing here checked that the wire shape this service publishes is the wire
  shape that repository implements. A field rename or a status remap would have
  been invisible until it broke every caller at once, at runtime.

  `describeWireContractConformance` joins the other suites in
  `tests/integration/src/conformance/`, and it is the odd one out on purpose:
  the rest are engine-agnostic and pin the seam *underneath* the endpoint, while
  this one pins the HTTP surface *above* it — statuses, the exact key set of
  every response body, and which refusal wins when a request is wrong in two
  ways at once. Its adapter is a transport rather than an engine, so an OPA or
  Cedar deployment of this same service satisfies it by answering identically
  over HTTP, which is precisely what the swap promise means.

  **The fixtures are JSON files** (`conformance/fixtures/wireContract/`), not
  literals in the runner. The enforcement layer is a different repository and
  need not be TypeScript; a table it can read is the only version of this
  contract that can be shared rather than re-typed, and re-typing it is the
  drift #125 was filed about. `requestCases.json` is every refusal — status,
  code, and what the message must and must not name — and
  `responseEnvelopes.json` is the key set of each response body, exhaustive in
  both directions: a response carrying a key the contract never promised fails
  as readily as one missing a key it did.

  It pins the contract **as #118 and #115 left it**, not as it was: a malformed
  body is `400 invalid_request` whether or not a credential was presented (it
  was `401` before #118), an oversized body is a `413 payload_too_large` deny
  envelope rather than Express's HTML page, whitespace in `resource` or `action`
  is refused rather than trimmed, an unknown property is refused and named,
  `subject` is omitted when the token carries no `sub` (#158), `satisfiedBy`
  appears on a passing rule group only (#135), and a collector fan-out that runs
  out of time is `403 collector_timeout` with an empty `reason.groups` (#115).
  `POST /verify/batch` is pinned alongside it — the envelope, the preserved
  order, `200` even when every entry denies, and the refusal that names the
  offending index and rejects the whole batch before any entry is decided.

  The deny envelope the READMEs print verbatim is now read from
  `responseEnvelopes.json` by `verifyInputValidation.test.mts` instead of being
  restated there, so the shape has one definition rather than a fourth copy.

- **A rule-purity conformance suite, so the contract `evaluate()` spends is one
  something can fail** ([#152](https://github.com/o3co/auth.policy-verifier/issues/152)).
  `evaluate()` runs every rule group rather than stopping at the first failure
  and justifies it in a comment — "Rules are pure predicates over attributes by
  contract, so running them all is safe." Nothing checked that: not a runtime
  check, not the type system, not lint, not CI, not a conformance suite. The
  four existing suites are all engine-level; none could be pointed at a rule.

  `describeRulePurityConformance` (and the `assertRuleIndependentOfContext`
  primitive under it) joins them in `tests/integration/src/conformance/`. It
  runs the contract's deciding test literally: the rules are collected through a
  **revocable** view of the `CollectorContext`, the view is revoked, and every
  rule is asked again. A rule that copied a string out at collect time answers
  identically; a rule that kept the request — or any object reached through it,
  which is why the view is revoked all the way down rather than at the top
  level — throws on the access, named in the failure. Determinism and
  non-mutation are checked in the same pass.

  Because the check is behavioural, it cannot be satisfied by renaming a
  variable, and its own negative cases are part of the suite: the violating
  shapes from `app.test.mts` and `metrics.test.mts` are run through it to prove
  it rejects them. Both builtin rule collectors are held to it and both pass.

  CI additionally greps `verify` bodies for `ctx.` / `context.` reads. That is a
  textual backstop for the obvious shape — it brace-matches the body rather than
  reading a line, but it is still a string search and does not see a context
  reached through a differently-named binding or a helper. It exists because the
  violation has now been written twice by copy-paste; the conformance suite is
  the check.

- **A per-decision audit log and a `GET /metrics` endpoint, so the PDP can
  answer "why was this denied?" from its own output**
  ([#111](https://github.com/o3co/auth.policy-verifier/issues/111)). There was
  no decision logging and no metrics anywhere: no record of allow/deny, no
  counter of decisions by outcome, no `/metrics`. `x-request-id` was read off
  the request and handed to collectors but never emitted, so a decision could
  not even be correlated with the caller's own trace. For an authorization
  decision point those are not optional telemetry — they are the operational
  surface, and without them an incident involving the PDP is undiagnosable.

  **The decision log.** Every decision now emits one structured event named
  `decision`, at `info`, through the same injected logger the failure events
  (#107) already used:

  ```json
  {"msg":"decision","requestId":"6f1c…","sub":"user-42","resource":"project:7","action":"read","decision":"deny","code":"invalid_scope","deniedBy":{"ruleType":"scope","refused":["invalid_scope"]},"durationMs":0.412}
  ```

  On an allow, `satisfiedBy` names the rule that satisfied each group —
  `RuleGroupOutcome.satisfiedBy` from
  [#135](https://github.com/o3co/auth.policy-verifier/issues/135), which is the
  rule that *decided* rather than merely the last one that ran. On a deny,
  `deniedBy` names the first failing group and every alternative in it that
  refused. One line per decision, so a `POST /verify/batch` of N entries emits N
  lines sharing one `requestId`, and `durationMs` measures the collector
  pipelines plus the evaluator rather than the HTTP round trip.

  `logging.level` (`LOG_LEVEL`) is the switch: the line is `info`, so `warn`
  turns the stream off and there is no second flag to forget. It is deliberately
  **not** at `warn` — a deny is a normal outcome for a decision point, and
  routing it there would let any caller manufacture warn-level noise until
  `warn` stopped meaning "something is wrong".

  **Never on the line:** the raw bearer token, the claim set beyond `sub`, and
  the caller's `context` object. The last of those is free-form and forwarded
  verbatim to collectors, so it is exactly where a calling service's own request
  payload ends up; logging it would make the audit stream a copy of that
  payload. This record is written on every request, successes included, and
  shipped to an aggregator whose blast radius is not the token's.

  **`GET /metrics`** serves the Prometheus text exposition format:
  `auth_decisions_total{decision}` (the allow/deny rate, exactly two series),
  `auth_denials_total{code}` (which rule is denying — the aggregate of the log
  line's `deniedBy`), `auth_decision_duration_seconds{decision}`,
  `http_request_duration_seconds{method,route,status}`, and the Node process
  defaults under `auth_policy_verifier_`. The HTTP histogram carries the same
  name and label set as auth.provider's, so one Prometheus job and one dashboard
  convention cover both halves of the stack.

  **Every label is bounded**, because an unbounded one mints a fresh time series
  per distinct value — which is how a metrics endpoint takes down the monitoring
  that was supposed to watch it, and none of these needs access to `/metrics` to
  reach. `resource`, `action` and `sub` are **not labels at all**: they come from
  the request body or the token and are unbounded by construction, so they live
  on the log line, where high cardinality is the point. `route` is the Express
  route pattern with unmatched requests collapsing to `route="unmatched"`;
  `method` is an allowlist of the nine methods this service serves, everything
  else `"other"` (Node's parser hands the server every method llhttp knows);
  and `code` — operator-bounded in practice, but a field on the `Rule` interface
  that a custom collector could derive per request — is capped at 32 distinct
  values, after which the rest collapse to `code="other"`.

  **`/metrics` is not gated by `http.callerAuth` (#108).** Prometheus scrape
  configs carry `authorization`, `basic_auth` and `oauth2` — not an arbitrary
  header — so gating it on `x-caller-token` would make it unscrapable by a stock
  scraper, and the workaround would be handing the credential that authorizes
  *decisions* to the monitoring system. The endpoint publishes counts and
  latencies over bounded labels and nothing about any individual decision. The
  boundary is the bind address, which is loopback by default (#108): put the
  scraper on the host — a sidecar in the same Kubernetes pod shares the network
  namespace and reaches `127.0.0.1:3000/metrics` with the default untouched —
  and where the bind must be `0.0.0.0` (containers), restrict the port at the
  network layer exactly as for `/verify`. `http.pathPrefix` moves the endpoint
  with everything else, so `pathPrefix = "/pdp"` means `/pdp/metrics` and the
  scrape config's `metrics_path` has to match.

  **Deliberately not published yet:** a per-dependency `up` gauge like
  auth.provider's. The equivalent here is the JWKS endpoint and there is no
  readiness-probe registry to sample; a gauge built from a second,
  hand-maintained list of dependencies is the drift auth.provider avoided by
  sampling its probes. Until then a JWKS outage stays visible as the
  `jwt_verification_unavailable` log event, emitted at `error` so it can be
  alerted on.

  **Operator note:** `/metrics` is a new **unauthenticated** endpoint that every
  deployment picks up on upgrade, and the decision log is new output on stdout.
  Neither needs configuration. A deployment that must not expose `/metrics`
  should keep the bind loopback (the default) or restrict the port; a deployment
  that does not want the decision stream sets `LOG_LEVEL=warn`.
- HS256 signing-secret rotation, so the algorithm this stack ships as its
  default can be rotated without a coordinated outage
  ([#112](https://github.com/o3co/auth.policy-verifier/issues/112)). The
  verifier held exactly one secret, so the instant auth.provider began signing
  with a new one, every token already in flight was denied until both services
  had restarted in lockstep — a fleet-wide 401 with a restart order as its only
  mitigation.

  Two new keys on `oauth.jwt`, in auth.provider's own rotation shape so one pair
  of values moves on both sides:

  - `oauth.jwt.kid` (env `OAUTH_JWT_KID`) — names the secret the issuer signs
    with today, matching the `kid` auth.provider stamps into every token.
  - `oauth.jwt.previousSecrets` — a list of `{ kid, secret, expiresAt }`, each a
    secret this deployment also accepts and the moment it stops accepting it.
    `expiresAt` is an ISO 8601 timestamp, evaluated per request, so an overlap
    window closes without a restart.

  Both are optional and both default to absent, which is exactly the previous
  behaviour: with no `kid` and no `previousSecrets`, one `secret` verifies every
  token and the header is never consulted. **Nothing changes for a single-secret
  deployment** — including one whose provider stamps a `kid` the verifier has
  never been told about.

  Two details worth knowing before configuring it:

  - **A token carrying no `kid` is still accepted.** `kid` is optional per
    RFC 7515 §4.1.4, and a symmetric token has no JWKS to look one up in, so
    tokens minted with a bare `{ alg: "HS256" }` header genuinely occur.
    Rotation must not turn those into a second outage, so a token without a
    `kid` is tried against every configured secret in turn. One with a `kid` is
    resolved by direct lookup, and an unconfigured `kid` is refused — the same
    model auth.provider uses, which never trial-verifies.
  - **`previousSecrets` is capped at 3 entries.** That trial is one signature
    check per configured secret, on the decision hot path, driven by an
    unauthenticated request — so the length of the list is the work an
    unbounded config would hand out. Three covers a rotation, plus a second one
    started before the first window closed, plus a spare. A longer list is not
    rotation but accumulation, and every entry in it can still *mint* tokens.

  **Operator procedure** — rotating the shared secret with no window:

  1. Generate the new secret: `openssl rand -hex 32`.
  2. **Verifier first.** Keeping the old secret as `secret`, add the *new* one
     to `previousSecrets` with an `expiresAt` past the cutover, set `kid` to the
     old secret's name, and restart. The verifier now accepts both; what the
     provider mints has not changed.
  3. **Then the provider.** Move it to the new `kid` / `secret`, keeping the old
     pair in *its* `previousSecrets`, and restart. Tokens now arrive signed with
     the new secret, and the verifier already accepts them.
  4. **Verifier again.** Swap the roles — new secret as `kid` / `secret`, old
     one in `previousSecrets` with an `expiresAt` of the access-token TTL plus a
     buffer (auth.provider ships one-hour tokens) — and restart.
  5. When that timestamp passes the retired secret stops verifying on its own.
     Delete the entry from both configs at your convenience.

  The field carries auth.provider's name, but on the verifier it means every
  secret accepted *besides* the current one, which is why step 2 stages the
  incoming secret there: an outage-free rotation needs the verifier to span the
  cutover from both sides.

  A malformed rotation block fails at config-parse time, at boot, naming the
  entry: a non-list `previousSecrets`, a missing or non-ISO `expiresAt`, a `kid`
  duplicated across entries, more entries than the cap, or `previousSecrets`
  with no `kid` naming the current secret. `previousSecrets` under RS256 /
  ES256 / EdDSA is refused rather than ignored — **an empty `previousSecrets = []`
  included**, since the check is on the key being present, not on it having
  entries — because those algorithms rotate through the JWKS at `jwksUri`,
  mirroring the guard auth.provider applies in the other direction. `kid` is
  the exception: it is accepted and ignored under the asymmetric algorithms,
  which match it against the JWKS they fetch, so it never breaks their boot.
  The HS256 `KeyResolverFactory` repeats every check when it builds the key
  set, so a hand-built config that never went through `AppConfigSchema` still
  fails inside `createApp` rather than serving.

  The only spellings of "nothing is being rotated" are **omitting
  `previousSecrets`** and `[]`. A `null` is refused, identically at the schema
  and at the runtime guard — every other optional key in the `oauth.jwt` block
  reads the same way, and a `null` reaching a config was produced rather than
  written (an unrendered template value, a missing env var), which makes "no
  rotation configured" the wrong thing to conclude from it. This is a
  deliberate, narrow divergence from auth.provider's `narrowPreviousSecretsArray`,
  which reads `null` as an explicit opt-out; the wire contract this ports — the
  `{ kid, secret, expiresAt }` triple and the kid-overlap semantics — is
  unchanged.

  A token whose `kid` matches nothing configured is rejected with
  `ERR_JWKS_NO_MATCHING_KEY`, logged at **warn** as `jwt_token_rejected`, not at
  error: `kid` is attacker-controlled, and an operator alerting on error must
  keep seeing provider outages rather than a stream of invented key ids
  ([#107](https://github.com/o3co/auth.policy-verifier/issues/107)).
- `@o3co/auth.policy-verifier.server` exports `checkHs256Rotation` /
  `parseHs256Rotation` (with `Hs256PreviousSecret`, `Hs256Rotation`,
  `Hs256RotationCheck`, `Hs256RotationConfig`, `Hs256RotationIssue`) and the
  constant `MAX_PREVIOUS_SECRETS`
  ([#112](https://github.com/o3co/auth.policy-verifier/issues/112)), for
  consumers building a JWT config by hand or registering their own HS256 key
  resolver. They apply the identical contract the schema does, so a hand-built
  config gets the same answer as a parsed one. Both now also apply the entropy
  floor over `secret` and every `previousSecrets[].secret`
  ([#114](https://github.com/o3co/auth.policy-verifier/issues/114)) — a config
  with no rotation at all is still checked, since the floor is one rule over
  every HS256 secret rather than a rotation-only concern.
- `@o3co/auth.policy-verifier.server` exports `measureSecretEntropyBytes` and
  `describeWeakSecret` with the constant `MIN_SECRET_ENTROPY_BYTES`
  ([#114](https://github.com/o3co/auth.policy-verifier/issues/114)), so a
  consumer that accepts its own operator secrets — a custom key resolver, a
  composition root assembling a JWT config — applies the identical reading
  rather than a second opinion about what a 32-character hex string is worth.
  `describeWeakSecret` takes the measurement and not the secret, which is the
  guarantee that a rejection cannot echo the value into a log.
- `@o3co/auth.policy-verifier.server` exports `resolveJwtTimeClaimBounds`
  (with `JwtTimeClaimConfig` / `JwtTimeClaimBounds`) and the constants
  `DEFAULT_MAX_TOKEN_AGE_SECONDS`, `DEFAULT_CLOCK_TOLERANCE_SECONDS` and
  `MAX_CLOCK_TOLERANCE_SECONDS`
  ([#110](https://github.com/o3co/auth.policy-verifier/issues/110)), for
  consumers mounting `createVerifyRouter` directly or building a JWT config by
  hand. It applies the same defaults, coercion and range checks the schema
  does, so a hand-built config gets the same answer as a parsed one.
- Bounds on the remote JWKS fetch, which happens inside a verify request
  whenever key resolution misses the cache
  ([#109](https://github.com/o3co/auth.policy-verifier/issues/109)):
  `oauth.jwt.jwksTimeoutMs` (default `5000`), `oauth.jwt.jwksCooldownMs`
  (default `30000`) and `oauth.jwt.jwksCacheMaxAgeMs` (default `600000`), with
  the matching `OAUTH_JWT_JWKS_TIMEOUT_MS` / `_COOLDOWN_MS` /
  `_CACHE_MAX_AGE_MS` env overrides in the standalone template. The defaults
  match what jose applied implicitly, so timing is unchanged; they are now
  stated (a jose release cannot silently retune the decision hot path) and
  tunable per deployment. Each must be a whole number of milliseconds —
  positive, or non-negative for the cooldown, where `0` means "refetch on every
  miss". `AppConfigSchema` validates them at config-parse time; the key
  resolver validates them again when it builds the key set, coercing the string
  form a HOCON env substitution (or a hand-built config assembled from
  `process.env`) delivers, so an unparsed value can no longer reach jose and be
  silently ignored in favour of its default. `@o3co/auth.policy-verifier.server`
  additionally exports `checkJwksUri`, `parseJwksUri` and
  `resolveJwksFetchBounds` for custom `KeyResolverFactory` implementations that
  fetch their own JWKS.
- Optional caller authentication for the decision endpoints
  ([#108](https://github.com/o3co/auth.policy-verifier/issues/108)). Setting
  `http.callerAuth.token` (env `HTTP_CALLER_AUTH_TOKEN`) makes `POST /verify`
  and `POST /verify/batch` require that shared credential from the calling
  service, in addition to the subject bearer token they already require.

  - The credential travels in `http.callerAuth.header` — default
    `x-caller-token` (env `HTTP_CALLER_AUTH_HEADER`), deliberately not
    `Authorization`, which carries the subject token. The two answer different
    questions: who a decision is about, versus which service may ask for one.
  - Compared in constant time, before the request body is parsed and before any
    collector pipeline runs, so an unauthenticated peer costs the process
    nothing. A missing credential and a wrong one get the identical `401`, body
    `{ "decision": "deny", "code": "caller_unauthenticated", "message": "Caller authentication failed" }`
    — the rejection must not tell a prober whether their guess had the right
    shape. Rejections log `caller_auth_rejected` at warn.
  - `GET /healthcheck` is never gated: an orchestrator probe has no credential
    to present, and it reveals nothing a decision does.
  - **Optional in v0.4.0** and off unless configured, so existing
    deployments (and container-to-container callers such as the cross-repo E2E)
    keep working. An empty `HTTP_CALLER_AUTH_TOKEN=` is rejected at boot rather
    than read as "disabled". Making it mandatory later is a one-line change to
    `CALLER_AUTH_REQUIRED` in `@o3co/auth.policy-verifier.server`'s
    `config/defaults` — see that constant's doc comment.
  - A shared credential is a floor, not a ceiling: it does not replace network
    policy or mTLS between the enforcement layer and this service.

- `@o3co/create-auth-policy-verifier` now generates `pnpm-lock.yaml` for the
  project it scaffolds, and accepts `--no-lockfile` to skip it
  ([#119](https://github.com/o3co/auth.policy-verifier/issues/119)). The
  template's `Dockerfile` installs with `--frozen-lockfile`, which needs a
  lockfile the template itself cannot ship: until the scaffolder has replaced
  every `workspace:*` with a published version, the dependency set a lockfile
  would pin does not exist. It is therefore resolved once, at scaffold time,
  against the rewritten `package.json` (`pnpm install --lockfile-only
  --ignore-workspace`) — commit the result.

  Best-effort by design: it needs `pnpm` (or `corepack`) and a reachable
  registry, and neither is guaranteed on the machine running the scaffolder.
  Failure prints what to run and leaves the scaffold successful, because the
  generated project is usable without a lockfile — it just cannot be built into
  an image until `pnpm install` has been run once. `generateLockfile` is
  exported alongside `scaffold` for programmatic use, and reports failure as a
  result rather than throwing.

### Changed

- **BREAKING**: JWT key resolution moves to the Module/Registry pattern —
  `createKeyResolver` and the `JwtKeyConfig` type are gone from
  `@o3co/auth.policy-verifier.server`'s public surface
  ([#37](https://github.com/o3co/auth.policy-verifier/issues/37),
  [#38](https://github.com/o3co/auth.policy-verifier/issues/38)).

  Key resolution was the last strategy routed through a hard-coded if-chain over
  a closed `z.enum(["HS256","RS256","ES256","EdDSA"])`, so a user-defined
  algorithm could be implemented but never selected from config. It now uses the
  same Module + Registry shape as `AttributeCollector`, `RuleCollector` and
  `ResourceParser`.

  A 0.3.1 caller that imported `createKeyResolver` (or annotated with
  `JwtKeyConfig`) must drop the import and pass `builtinKeyResolversModule` in
  `createApp({ modules })` instead. `KeyResolver` itself survives — though as of
  [#170](https://github.com/o3co/auth.policy-verifier/issues/170), below, it is
  exported from the server package rather than from core.

- **BREAKING**: `AttrLiteralIn` / `AttrLiteralNotIn` `ruleType` strings change —
  `computeValuesKey` hashes with FNV-1a 64-bit instead of `node:crypto` SHA-256
  ([#34](https://github.com/o3co/auth.policy-verifier/issues/34)).

  This removed the only `node:*` import in core and builtins, so both packages
  now load on edge and non-Node server runtimes (Cloudflare Workers, Deno, Bun,
  Vercel Edge) alongside Node.js 22+. **Browsers are deliberately not on that
  list**: a browser-side decision can be bypassed by patching the JS, so
  authorization must be enforced server-side. (An earlier README revision listed
  them by mistake; the corrected wording ships in 0.4.0.)

  The hash is wire-visible — it appears in `reason.groups[].ruleType` — so
  anything asserting on those exact strings needs updating. 64-bit was chosen
  over 32-bit during review: short random strings collide under FNV-1a 32-bit
  within seconds, and a collision would silently OR-combine distinct rules on the
  same attribute, weakening authorization rather than merely mislabelling it.

- **BREAKING**: core's input vocabulary is neutral — `CollectorContext.payload:
  VerifierPayload` becomes `subject: SubjectAttributes`, and
  `KeyResolver` / `KeyResolverFactory` move to the server package
  ([#170](https://github.com/o3co/auth.policy-verifier/issues/170), the one
  purpose-distortion of the o3co/auth#11 audit). Core sold itself as the
  neutral engine ("drop-in replaceable with OPA or Cedar"), but its context
  required a JWT claim set by type: a subject could not reach the engine except
  as claims. The pin was type-only — the engine never read a claim field — so
  the fix is a rename, not a redesign:

  - **core**: `VerifierPayload` is replaced by `SubjectAttributes`
    (`{ readonly [key: string]: unknown }` — a verified-attributes bag with no
    named JWT fields), and the context field is `subject`. The `KeyResolver` /
    `KeyResolverFactory` types and the `keyResolverRegistry` slot of
    `ModuleContext` leave core; `Module<C extends ModuleContext =
    ModuleContext>` is now generic so a host can initialize modules with a
    wider context. `Registry` stays in core.
  - **server**: `KeyResolver` / `KeyResolverFactory` now live in
    `@o3co/auth.policy-verifier.server`, alongside the new
    `ServerModuleContext` (the base context plus `keyResolverRegistry`) that
    `createApp` initializes modules with; `builtinKeyResolversModule` is a
    `Module<ServerModuleContext>`. The JWT→bag mapping now visibly lives at
    one edge: the token authenticator spreads the verified claims (plus
    `authScheme`) into the bag, and `AuthenticationResult` carries `subject`
    instead of `payload`.
  - **builtins**: `PayloadSubjectIdCollector`, `PayloadScopeCollector` and
    `ResourceActionScopeRuleCollector` read `subject.sub` / `subject.azp` /
    `subject.scope` with local narrowing — claim vocabulary is builtins'
    vocabulary. A claim that is not a non-empty string is no longer promoted
    (previously a non-string `sub` would have been). **Registered collector
    names are unchanged.**

  **The runtime wire contract, HOCON keys, env vars and collector registration
  names are all unchanged** — only TypeScript types and field names moved.
  **Migration:** a custom collector reads `context.subject` where it read
  `context.payload` (narrowing values itself — the bag is `unknown`-valued); a
  consumer importing `VerifierPayload` uses `SubjectAttributes`; one importing
  `KeyResolver` / `KeyResolverFactory` imports them from the server package; a
  module registering key resolvers types itself `Module<ServerModuleContext>`.
  Note the removed/renamed fields compile silently for consumers that only
  index into the bag — the open index signature admits any key — so treat this
  entry, not the compiler, as the migration signal.

- **BREAKING**: collectors no longer receive the raw credential unless the
  deployment states it —
  `VerifierPayload.token` is removed
  ([#175](https://github.com/o3co/auth.policy-verifier/issues/175), from #126
  item 1). Every collector received the raw, replayable bearer token via
  `CollectorContext.payload`; a collector that logged its context leaked a live
  credential. Collectors now get verified claims only. The one legitimate use —
  a project-side collector calling a downstream API *as the subject* (token
  forwarding/exchange) — opts in with `verify.credentialToCollectors =
  "expose"` (`VERIFY_CREDENTIAL_TO_COLLECTORS`; an enum, not a boolean, so the
  string an env substitution delivers needs no coercion path), which surfaces
  the credential as **`CollectorContext.credential`** — a stated, greppable
  config decision. **Migration:** a collector reading `payload.token` sets the
  config key and reads `context.credential` instead. The authenticator's
  `AuthenticationResult` now carries `credential` beside `payload`; the route,
  not the authenticator, owns the exposure decision.

- **BREAKING**: two collectors writing **different** values to the same scalar
  attribute key now deny the decision instead of silently last-writer-winning
  ([#174](https://github.com/o3co/auth.policy-verifier/issues/174), from #126
  item 2). A collector-ordering mistake used to weaken authorization with no
  signal anywhere; an attribute map whose content depends on collector order is
  not something to authorize from. The merge throws the new
  `AttributeConflictError` (exported from core; message names the KEY only —
  values are claims and may be sensitive), and `/verify` answers it exactly as
  it answers a #115 timeout: `403` with `decision: "deny"`, `code:
  "attribute_conflict"`, an empty `reason`, and the detail on the operator's
  log line. Identical re-writes (same primitive value, or the same object
  reference) are not conflicts, so trivially-redundant collectors keep working;
  array-valued keys are unaffected and still concatenate. **Migration** for a
  deployment that relied on deliberate override chains: give the key one owning
  collector, or namespace the keys.

- A scaffolded project keeps `"private": true`
  ([#126](https://github.com/o3co/auth.policy-verifier/issues/126) item 4).
  `create-auth-policy-verifier` used to delete the field, so the project it
  generated — an authorization service carrying policy code and config — was
  publishable by default, and an accidental `npm publish` succeeded. Publishing
  a scaffolded service is the rare intent; state it by removing the field.

- **BREAKING**: `HasPermission` matches exactly and case-sensitively
  ([#155](https://github.com/o3co/auth.policy-verifier/issues/155)).

  #116 made `HasScope` compare scope values exactly (RFC 6749 §3.3 makes them
  opaque), and #117 carried the same principle into
  `DotNotationResourceParser`: compare what was written, never a normalized
  guess at what was meant. The permission vocabulary was never visited —
  `HasPermission` lowercased both sides — so the exact divergence #117 closed
  had re-entered through the permission door: the parser preserves case, making
  `Project:1` and `project:1` two namespaces to a scope rule, while
  `ResourceActionPermissionRuleCollector` builds `{raw}.perm:{action}` from
  those same resources and `HasPermission` collapsed them into one.

  Wildcards in a **granted** permission are kept, deliberately: a `*` is match
  structure the policy author wrote into the grant, not a rewrite of both sides
  behind their back. The literal halves around it now also compare exactly and
  case-sensitively, and multiple wildcards still never match.

  **Migration:** a deployment relying on case-mixed permission grants (a role
  granting `Posts.*` against permissions built from a `posts:…` resource) now
  sees denials where it saw grants. The change only ever narrows — nothing
  that was denied before is granted now. Align the case of granted permissions
  with what the resource parser actually emits; `ATTR_PERMISSIONS` /
  `Role.permissions` values are compared verbatim.

- **BREAKING**: `VerifierPayload.tokenType` is renamed to `authScheme`
  ([#158](https://github.com/o3co/auth.policy-verifier/issues/158)).

  One name meant two unrelated things, and both of them appear in
  `jwt/tokenAuthenticator.mts`. In config, `tokenType` is the `typ` header the
  deployment accepts — `"at+jwt"`, RFC 9068 §2.1's access-token type, pinned so
  an `id_token` signed with the same key cannot pass. On the payload it was the
  `Authorization` scheme the token arrived under — `"Bearer"`, RFC 6750. Both
  readings have a standard behind them, which is how the collision survived; a
  reader who knows only the config key and then meets `payload.tokenType` in a
  collector has no way to notice they are looking at something else.

  The payload field is the one that gave the name up, for three reasons: it is
  not a token type at all but a fact about a request header; the config key is
  what every deployment's HOCON, the `OAUTH_JWT_TOKEN_TYPE` variable and both
  READMEs already say, so renaming *that* would break every config file to fix a
  name that is accurate; and the payload field is written on exactly one line
  and read by nothing in this repo.

  ```diff
  -const scheme = payload.tokenType;
  +const scheme = payload.authScheme;
  ```

  **This one does not fail to compile, and what is left behind is not empty.**
  `VerifierPayload` carries an open index signature so custom claims can ride
  along, so `payload.tokenType` is still a legal read — `unknown`, and the type
  checker will not point at a single call site. Grep for it rather than trusting
  `tsc`.

  What that read now returns has changed in kind, not just in value. The
  verifier built the payload as `{ ...decoded, token, tokenType: scheme }` —
  the claims spread **first**, then its own value written over the top — so a
  token carrying a `tokenType` claim had that claim silently overwritten with
  `"Bearer"` and could not be observed at all. The verifier no longer writes
  that slot. `payload.tokenType` is therefore whatever the token's claims
  contained, and `undefined` when the token carries no such claim.

  So this is a **new exposure**, not a claim that was always visible under
  another name: a field that used to hold the verifier's own near-constant
  string now holds token-supplied data, in the same shape as the trust boundary
  #123 drew around `requestContext`. The trust level is not identical and should
  not be overstated — in `mode = "verify"` these claims arrived under a verified
  signature from a pinned issuer, so this is issuer-attested data, not the
  caller-typed body that `UntrustedRequestContext` brands. In
  `mode = "insecure-decode"` no signature was checked at all. Either way it is
  no longer *the verifier's* value, and nothing validates a custom claim of that
  name.

  **What to do:** a collector that read `payload.tokenType` for the
  authorization scheme must move to `payload.authScheme`; it must not be left in
  place on the assumption that the field is now absent, because a token can put
  something there. If a deployment's issuer mints a `tokenType` claim, that claim
  becomes visible to collectors for the first time — which is a change worth
  knowing about even for a consumer that never read the field.

- **BREAKING (types only)**: `Rule.verify` now takes a `ReadonlyAttributes`
  (`ReadonlyMap<string, unknown>`) instead of `Attributes`
  ([#152](https://github.com/o3co/auth.policy-verifier/issues/152)).

  The evaluator hands the **same live map** to every rule in every group, so a
  rule that wrote into it would silently change the inputs of every group
  evaluated after it — and nothing said it must not. `Object.freeze` was
  considered and rejected: it does not affect a `Map`'s contents, whose entries
  live in an internal slot, so `map.set(...)` still succeeds on a frozen one. It
  would have been a guard that guards nothing. The type is the guard instead.

  **What a rule author must change:** a rule that annotates its parameter,
  one line each.

  ```diff
  -verify(attrs: Attributes): boolean {
  +verify(attrs: ReadonlyAttributes): boolean {
  ```

  `ReadonlyAttributes` is exported from `@o3co/auth.policy-verifier.core`. Every
  read a rule already does — `get`, `has`, `size`, iteration — is unchanged; only
  `set` / `delete` / `clear` are gone, and a rule that called one of those was
  violating the contract already. A rule written as an object literal typed
  `Rule` needs no change at all: it picks the parameter type up contextually.
  Note that TypeScript's method-parameter bivariance means an implementation
  that keeps the old `Attributes` annotation still *compiles* — it simply keeps
  write access it is not supposed to use, which is why the builtins were all
  moved over rather than left to the compiler.

  `Attributes` itself is **unchanged** and still a mutable `Map`:
  `AttributeCollector.collect` builds one by writing into it, and
  `AttributePipeline` merges them the same way. Only the rule's view is narrowed.

- **BREAKING (meaning, not signature)**: the Collector / Rule / Attribute
  contract in `AGENTS.md` has been rewritten, and it now forbids a different set
  of things ([#152](https://github.com/o3co/auth.policy-verifier/issues/152)).
  Anyone who wrote a custom rule against the old text should re-read it.

  The old sentence — "Rules must not reference `CollectorContext`, close over
  request state, or perform side effects" — was wrong in two opposite
  directions. It **illegalized** the project's own flagship pattern:
  `ResourceActionScopeRuleCollector` computes
  `` `${context.action}:${context.resource.resourceType}` `` at collect time and
  hands the string to `new HasScope(...)`, which "closes over request state" by
  the letter of the rule while leaving `HasScope.verify` a perfectly
  deterministic function of `attrs`. And the violation pattern it described —
  a rule returning a captured comparison "while ignoring `attrs`" — was too
  narrow to catch the real violation in this repo, which read `attrs` *and* the
  request.

  The prohibition has moved from **capturing at collect time** to **reading the
  context at verify time**:

  - `verify` must be a deterministic, side-effect-free function of `attrs`.
  - A rule **may** hold values fixed at collect time — *what it looks for*.
  - A rule **must not** retain `CollectorContext`, or any live reference into
    it, and read it inside `verify`.
  - The deciding test: collect the rule, discard the context, call
    `verify(attrs)` — the answer must be unchanged.

  So a rule that was legal under the old *text* may be illegal now (one that
  keeps `ctx` and reads it in `verify` — previously indistinguishable from the
  blessed pattern), and one that looked illegal is explicitly legal (fixing a
  comparand at collect time). No runtime behaviour changed for a rule that was
  already pure.

  Also **dropped**: the old text's prescribed fix, "a collector writes both
  values into attributes under well-known keys". For the scope rule that would
  have meant adding `ATTR_ACTION` / `ATTR_RESOURCE_TYPE` to core, which the
  Core Vocabulary Scope section directly below it forbids — those keys are
  request-shaped, not the transport-neutral OAuth/OIDC/RBAC subject facts
  `ATTR_*` is reserved for. Promoting both operands into attributes remains a
  fine thing for a *consuming project* to do under its own keys (see
  `metrics.test.mts`); it is no longer prescribed as the only correct shape.

- **BREAKING**: every numeric config knob is now read by one function at both
  boundaries, and a value that is not a whole number in range refuses to boot
  instead of being coerced into one
  ([#157](https://github.com/o3co/auth.policy-verifier/issues/157)).

  `AppConfigSchema` validates config files; the runtime guards validate the
  hand-built config objects `createApp` also accepts. Since #109 and #112 the
  URI and rotation invariants have shared **one** check function across both —
  `checkJwksUri`, `checkHs256Rotation` — precisely so that a hand-built config
  cannot get a different answer from a parsed one, which is the tiebreaker the
  `previousSecrets` `null` contract was decided on. The numeric knobs were the
  exception: the schema re-implemented each as a `z.coerce.number().int()…`
  chain and shared only the *constants* with `resolveBound`. They had already
  drifted, and silently:

  | config value | before, via a config file | before, hand-built | now, both |
  | --- | --- | --- | --- |
  | `oauth.jwt.jwksCooldownMs = false` | `0` — refetch on every miss | refused at boot | refused at boot |
  | `oauth.jwt.jwksTimeoutMs = true` | a 1 ms fetch timeout | refused at boot | refused at boot |
  | `oauth.jwt.clockToleranceSeconds = false` | `0` | refused at boot | refused at boot |
  | `oauth.jwt.maxTokenAgeSeconds = true` | a 1-second ceiling | refused at boot | refused at boot |
  | `verify.maxBatchSize = null` | refused at boot | the 50-entry default | refused at boot |
  | `http.port = "abc"` | `NaN` → an arbitrary bound port | — | refused at boot |
  | `http.port = false` | `0` → an arbitrary bound port | — | refused at boot |

  Both boundaries now call `resolveBound` with the same spec, so each knob has
  one default, one accepted range, and one refusal message naming the key the
  operator wrote. The specs live in one table (`config/bounds.mts`) rather than
  beside their consumers, because `jwt/tokenAuthenticator.mts` pulls in jose and
  `routes/verify.mts` pulls in express — a spec that lived next to either could
  not be shared with the schema without dragging those in behind it.

  **A boolean is refused rather than coerced**, at both boundaries. `Number(true)`
  is 1 and `Number(false)` is 0, so coercing invents a bound the operator never
  wrote — a one-millisecond JWKS timeout, or the zero cooldown that is exactly
  the fetch storm the knob exists to prevent. A boolean in a numeric slot is a
  configuration mistake, and HOCON hands the value over as a string in any case.
  A **blank string** is refused for the same reason: `VAR=` substitutes an empty
  string and `Number("")` is 0, which the knobs whose floor is 0 would otherwise
  read as a deliberate zero — the silent failure `http.callerAuth.token` already
  refuses.

  **The seven knobs, and what each now accepts** (unchanged unless noted):

  - `http.port` — 1 to 65535. **New bound**: this knob predated the doctrine and
    carried no `.int().positive()` at all, so `-1`, `70000`, `3.5` and `NaN` all
    reached `listen()`. `0` is excluded although `listen(0)` accepts it: it binds
    an arbitrary free port, so the address the enforcement layer was configured
    to call stops resolving to this process. (This is the straggler noted in
    [#158](https://github.com/o3co/auth.policy-verifier/issues/158), which can
    now drop it.)
  - `oauth.jwt.jwksTimeoutMs` — a positive integer number of milliseconds.
  - `oauth.jwt.jwksCooldownMs` — a non-negative integer number of milliseconds.
  - `oauth.jwt.jwksCacheMaxAgeMs` — a positive integer number of milliseconds.
  - `oauth.jwt.maxTokenAgeSeconds` — a positive integer number of seconds.
  - `oauth.jwt.clockToleranceSeconds` — an integer between 0 and 300 seconds.
  - `verify.maxBatchSize` — a positive integer number of entries.

  **`createVerifyRouter` now validates its `maxBatchSize` at construction.** It
  was the one knob with no runtime guard at all: `config.maxBatchSize ?? 50`
  read `null` as "unset" where the schema refused to boot, and let a `0` through
  as a cap that rejects every batch there is. Its type widens from `number` to
  `number | string`, matching `JwksFetchConfig` and `JwtTimeClaimConfig` — this
  is also a boundary a caller assembling a config from `process.env` reaches.

  **Not changed**: every value a working deployment already sets parses to the
  same number it did before, the defaults are the same, and the string form a
  HOCON `${?VAR}` substitution delivers is still accepted for every knob — the
  shared reader coerces it, which is what the schema's `z.coerce` used to do.
  `@o3co/auth.policy-verifier.server` additionally exports `DEFAULT_HTTP_PORT`
  and `MAX_TCP_PORT`.

  **Migration**: if a deployment sets any of these from a config file with a
  boolean, a `null`, an empty variable, or a fractional/out-of-range number, it
  now fails at boot with a message naming the key. Write the number it meant.
- **BREAKING (types only)**: the `EventLogger` port
  (`@o3co/auth.policy-verifier.core`) now requires `info` alongside `warn` and
  `error` ([#111](https://github.com/o3co/auth.policy-verifier/issues/111)).
  `EventLogger` is the narrow shape this project is willing to *demand* of a
  caller, and until now every event it carried was a failure. The per-decision
  audit line is emitted on the **successful** path, so a port with no
  non-failure level would have forced it to `warn` — which stops `warn` meaning
  "something is wrong" the moment a caller sends a request that is correctly
  denied.

  Nothing that satisfied the port before is excluded by this: every logger with
  `warn` and `error` has `info`, `Logger` still satisfies it, and a pino
  instance still needs no adapter. Only a hand-built object literal with
  *exactly* those two methods — a test double, typically — stops compiling. Add
  a no-op `info` to it. There is no runtime behaviour change for such a logger
  beyond receiving the new event.
- **BREAKING**: `DotNotationResourceParser`
  (`@o3co/auth.policy-verifier.builtins`) now validates a canonical grammar and
  refuses what it used to repair
  ([#117](https://github.com/o3co/auth.policy-verifier/issues/117)). The derived
  `resourceType` is the authorization namespace —
  `ResourceActionScopeRuleCollector` turns it into the `{action}:{resourceType}`
  scope that must be granted — so two distinct resources that parsed to the same
  type were authorized identically, and a caller could reach resource A through a
  grant written for resource B. This is [#116](https://github.com/o3co/auth.policy-verifier/issues/116)'s
  principle applied one layer earlier: stop silently rewriting authorization
  identifiers, on the resource side as well as the scope side.

  The accepted grammar:

  ```text
  resource = segment *( "." segment )
  segment  = type [ ":" id ]
  type     = 1*tchar
  id       = 1*tchar
  tchar    = %x21 / %x23-2D / %x2F-39 / %x3B-5B / %x5D-7E
             ; RFC 6749 NQCHAR less "." and ":"
             ; i.e. printable ASCII except space, `"`, `\`, "." and ":"
  ```

  - **Separator preserved**: `resourceType` is now the segment types joined with
    `.` instead of `_`. `"project:1.member:2"` derives `project.member`, not
    `project_member`. The old join collapsed the nested type `a.b` and the flat
    type literally named `a_b` onto one string; `.` is now reserved as the
    separator and cannot occur inside a type, so distinct type sequences produce
    distinct types. `_` is an ordinary type character.
  - **Empty segments refused**: `""`, `a..b`, `.a`, `a.`, `a:` and `:1` now
    throw. `a..b` used to parse, landing in whatever namespace the empty types
    produced.
  - **Extra `:` components refused, not truncated**: `a:1:2` used to be read as
    `a:1` with the tail silently dropped, widening a deliberately narrowed
    identifier. It now throws.
  - **Whitespace refused, not trimmed**: `"  project:1  "` and `"project : 1"`
    now throw. Trimming made them one resource for scope rules while
    `ResourceActionPermissionRuleCollector`, which reads `raw`, still saw two.
  - Characters outside the grammar (non-ASCII, `"`, `\`, control characters) are
    refused: a type that cannot appear in an OAuth scope value is a type no
    issuer could grant.
  - **Migration** — a deployment whose config or callers name resources whose
    derived types collide under the old join must rename one side before
    upgrading, because the two now authorize separately:
    - Scope grants and policy referring to a nested type must be rewritten from
      `<action>:a_b` to `<action>:a.b`. A grant of `read:project_member` no
      longer authorizes the resource `project:1.member:2`; that resource now
      requires `read:project.member`. A resource whose type is genuinely the
      single flat segment `project_member` is unaffected.
    - Resource strings sent by callers must be canonical: no surrounding or
      inner whitespace, no empty segments, at most one `:` per segment. A caller
      that was sending `"project : 1"` and relying on the trim must send
      `"project:1"`.
    - An id that needs `.` or `:` must be encoded (percent-encoding round-trips
      through the grammar) or handled by a `ResourceParser` written for that
      syntax.
  - New `ResourceParseError` exported from `@o3co/auth.policy-verifier.core`,
    carrying the refused string (`raw`) and the reason (`detail`). Any
    `ResourceParser` should raise it for input outside its syntax.
  - `POST /verify` and `POST /verify/batch` answer **400 `invalid_request`** for
    a `resource` the parser refuses — the caller's syntax error, not a server
    fault — instead of 500, and no longer log it as `verify_internal_error`, so
    a client looping on a typo cannot manufacture an incident. The batch
    endpoint validates every entry's resource before deciding any of them, and
    names the offending index. Any other throw from a parser still surfaces as
    500.
- **BREAKING**: `HasScope` (`@o3co/auth.policy-verifier.builtins`) now matches
  scopes exactly instead of normalizing them
  ([#116](https://github.com/o3co/auth.policy-verifier/issues/116)). The old
  matcher lowercased both sides, rewrote a bare granted scope to `read:<scope>`,
  and destructured on `:` so that everything after the second segment was
  dropped — each of which could satisfy a requirement the issuer never granted.
  OAuth 2.0 scope values are case-sensitive opaque strings (RFC 6749 §3.3).
  - **Case**: matching is now case-sensitive. `read:PROJECT` no longer satisfies
    a `read:project` requirement (old: matched → new: denied).
  - **Multi-colon**: a scope is no longer split at `:`. `read:project:restricted`
    no longer satisfies `read:project` (old: matched, silently widening a
    deliberately narrowed grant → new: denied), and `read:project:restricted`
    now satisfies its own identical requirement (old: never matched, because the
    granted value was truncated to `read:project` before comparison → new:
    matched).
  - **Bare-scope rewrite**: a granted scope containing no `:` is now compared
    literally. It is no longer rewritten to `read:<scope>` unless the new
    `allowBareScopeRewrite` option is explicitly enabled (default `false`).
    Even when enabled, only a scope with no `:` is rewritten — a value such as
    `project:restricted` is never re-interpreted.
  - **Migration** — a deployment whose issuer emits bare resource names
    (`project` rather than `read:project`) must opt back in, or every such token
    starts being denied:
    - HOCON: `{ collector = "ResourceActionScopeRuleCollector", allowBareScopeRewrite = true }`
    - TypeScript: `new ResourceActionScopeRuleCollector({ allowBareScopeRewrite: true })`
      or `new HasScope(scope, { allowBareScopeRewrite: true })`
    - A deployment whose issuer emits `{action}:{resourceType}` scopes in the
      exact case the policy requires needs no change.
  - A non-string entry in `ATTR_SCOPES` now denies instead of throwing a
    `TypeError` (which surfaced as a 500 rather than a decision).
- **BREAKING**: the `reason` payload of `POST /verify` and `POST /verify/batch`
  responses (and the `RuleGroupOutcome` type in
  `@o3co/auth.policy-verifier.core`) now reports each rule group honestly
  ([#135](https://github.com/o3co/auth.policy-verifier/issues/135)). The old
  `rules` field meant two different things — every alternative on a failing
  group, but only the single passing rule on a passing group — so a consumer
  aggregating "rules evaluated" miscounted.
  - `reason.groups[].rules` is **renamed to `reason.groups[].evaluated`** and
    now always means the same thing: every rule the group actually ran, in
    evaluation order. On a failing group the content is unchanged (every
    alternative ran and is listed). On a passing group it now also includes the
    alternatives that were tried and failed *before* the passing rule, followed
    by the passing rule itself; alternatives after the passing rule never ran
    and are still not listed.
  - **New `reason.groups[].satisfiedBy`**, present exactly on passing groups:
    the rule that satisfied the group — always the last element of `evaluated`.
    Failing groups carry no `satisfiedBy`.
  - Migration for consumers of the wire contract:
    - "which rule satisfied a passing group" — read `group.satisfiedBy`
      (previously `group.rules[0]`).
    - "which alternatives failed in a failing group" — read `group.evaluated`
      (previously `group.rules`).
    - "how many rules ran" — `group.evaluated.length` is now exact; the old
      `rules` undercounted passing groups that tried failing alternatives
      first.
  - Unchanged: the group-level `passed` flag, evaluation-order listing of
    `reason.groups`, and the deny `code` / `message` (still the first
    alternative of the first failing group).
- **BREAKING**: the wire-config pair `oauth.jwt.validate` (boolean) and
  `oauth.jwt.allowInsecureDecode` was folded into a single enum
  `oauth.jwt.mode = "verify" | "insecure-decode"`, defaulting to `"verify"`
  ([#134](https://github.com/o3co/auth.policy-verifier/issues/134)).

  | Before | After |
  |---|---|
  | `validate = true` (default) | `mode = "verify"` (default) |
  | `validate = false` + `allowInsecureDecode = true` | `mode = "insecure-decode"` |
  | `validate = false` alone (refused to boot) | not expressible — the mode string itself is the consent |

  Configs still carrying the removed keys fail at parse time (and at
  `createApp` for hand-built config objects) with a migration message, exported
  from `@o3co/auth.policy-verifier.server` as `JWT_MODE_MIGRATION_MESSAGE`:
  `oauth.jwt.validate/allowInsecureDecode were replaced by oauth.jwt.mode; set
  mode = "verify" or the explicit "insecure-decode"`.

  The standalone template's env override `OAUTH_JWT_VALIDATE` (and
  `OAUTH_JWT_ALLOW_INSECURE_DECODE`) was replaced by `OAUTH_JWT_MODE`.

  Rationale: after #131, `validate = false` still enforced `exp`/`nbf`, so the
  key no longer named what it gates. The value `"insecure-decode"` is
  self-documenting consent — an accidental env-var flip can produce a stray
  boolean, but never that literal string — preserving the intent of the #106
  double opt-in in a single explicit knob. The internal router-facing
  discriminated union (`validate: true` / `validate: false` +
  `allowInsecureDecode: true`) is unchanged; only the wire config and the
  wire-to-internal mapping changed. Decode-only deployments still boot with the
  `jwt_validation_disabled` event logged at error level.

- The release workflow no longer gates the whole publish on one package
  ([#120](https://github.com/o3co/auth.policy-verifier/issues/120)). It used to
  ask npm whether `@o3co/auth.policy-verifier.core` was already at the tag's
  version and, if so, skip publishing entirely. Publishing this workspace is
  four independent registry writes — `.core`, `.builtins`, `.server` and
  `@o3co/create-auth-policy-verifier` — so a run that published core and then
  failed on another package left that version half-released, and every retag
  from then on hit the gate, did nothing, and never published the missing
  packages. `pnpm -r publish` already skips per package what is already on the
  registry, so the gate is now gone: rerunning a tag publishes exactly the
  packages that are missing. `auth.provider` removed the same gate for the same
  reason in [o3co/auth.provider#111](https://github.com/o3co/auth.provider/pull/111).

  The workflow also now refuses a tag that is not `v` + a SemVer version, or
  whose version has no `## [X.Y.Z]` section in this file, before it builds or
  publishes anything — the CHANGELOG cut required by
  [`docs/release-policy.md`](docs/release-policy.md) R2/R6 is now checked rather
  than assumed. Prerelease tags are accepted in full SemVer form
  (`v1.2.3-rc.1`, `v1.2.3-rc-1`, `v1.2.3-0.3.7`); build metadata
  (`v1.2.3+build.5`) is refused, because npm ignores `+…` when comparing
  versions and two such tags would be one registry version.

- CI now gates dependency advisories and publish readiness, closing the gap
  against `auth.provider`'s pipeline for the same stack
  ([#122](https://github.com/o3co/auth.policy-verifier/issues/122)).

  `pnpm audit --prod --audit-level=low` runs before lint and build. It is
  exposed as the root `audit` script, which is what `make audit` has always
  called — that target was broken, because no such script existed
  ([#145](https://github.com/o3co/auth.policy-verifier/issues/145)); CI and a
  contributor's laptop now run the identical command.

  A `publish-readiness` job tarballs every package `pnpm -r publish` would
  offer to the registry — read back from pnpm rather than matched against a
  name pattern, so it cannot drift from the real publish surface — and then
  builds the scaffold out of the packed `@o3co/create-auth-policy-verifier`
  tarball against those tarballs, rather than against the `workspace:*` links
  a local build resolves. A template referencing a symbol that is not in the
  published tarball is invisible in the workspace, where `src/` is right there,
  and used to surface only after the tag was pushed. The job also asserts that
  no tarball ships compiled tests or a `#/` subpath specifier in `dist/`, and
  that `templates/versions.json` pins every workspace dependency the shipped
  template declares.

- Published tarballs no longer contain compiled test files. Each package's
  `tsconfig.json` excludes `src/**/__tests__/**`, so `dist/__tests__/` is no
  longer emitted or shipped by `.core`, `.builtins`, `.server` or
  `@o3co/create-auth-policy-verifier`. Those files also carried the only `#/`
  subpath specifiers that survived into `dist/`, which resolve through each
  package's own `imports` map to `./src/*` under the `development` condition —
  a path no tarball ships, so any consumer running under Vitest or `tsx watch`
  could resolve them into nothing. The scaffold's own
  `templates/standalone/src/__tests__/` is consumer-facing source and is still
  shipped, unchanged.

- `pnpm -r --if-present run typecheck` in `ci.yml` and `release.yml` was a
  no-op — no package defined a `typecheck` script, and `--if-present` swallowed
  it silently ([#145](https://github.com/o3co/auth.policy-verifier/issues/145)).
  Every workspace package now defines one, and both workflows call the root
  `typecheck` script (also `make typecheck`). It runs against a
  `tsconfig.typecheck.json` covering `src/**/*` *including* `__tests__`, which
  the build now excludes — so making the step real is what keeps test files
  type-checked at all. Turning it on surfaced three pre-existing type errors in
  `tests/integration`, a package that has no build step and had therefore never
  been type-checked; they are fixed.
- The standalone template's `Dockerfile` no longer rebuilds into a different
  image each time, and now ships a health signal
  ([#119](https://github.com/o3co/auth.policy-verifier/issues/119)).

  - **Reproducible inputs**: the base image is pinned by digest
    (`node:24-alpine@sha256:…`) rather than by a moving tag, global `corepack`
    is pinned to a version instead of resolving to whatever is latest at build
    time, and dependencies install with `pnpm install --frozen-lockfile` from a
    committed `pnpm-lock.yaml` instead of re-resolving every range. The
    lockfile is a required build input — a build without one fails at the
    `COPY` rather than quietly resolving something new. Dependabot's `docker`
    ecosystem now watches `templates/standalone`, so the digest is bumped
    deliberately rather than left to rot.
  - **Dependencies resolved once**: the runtime stage takes `node_modules` from
    a `pnpm prune --prod` of the same tree the build used, instead of running a
    second `pnpm install --prod`. A second install is a second resolution, and
    therefore a second chance for the runtime image to contain something the
    build never saw.
  - **Non-root**: `pnpm install` and `pnpm run build` run as `node` in every
    stage, matching the pattern auth.provider's template already uses.
  - The builder stage copies `tsconfig*.json` rather than `tsconfig.json`
    alone, so the `tsconfig.typecheck.json` the template now ships reaches the
    image and `pnpm run typecheck` works in the test and develop stages.
  - **`EXPOSE`** declares the port, derived from the same `HTTP_PORT` the app
    reads.
  - **`HEALTHCHECK`** probes `GET /healthcheck` — at the container's own
    routable address, not `127.0.0.1`. Since [#108] made the config bind
    loopback by default, a container that keeps that default is reachable from
    nothing, yet a loopback probe passes anyway: it would report `healthy` for
    a container no caller can reach. Probing the address the container is
    reachable at asks the same question a caller does, so a missing
    `HTTP_HOSTNAME=0.0.0.0` surfaces as `unhealthy` instead of being masked.
    The probe follows `HTTP_PORT` and `HTTP_PATH_PREFIX`, and needs no
    credential — `GET /healthcheck` is never gated by `http.callerAuth`.

    The one shape this is wrong for is a sidecar sharing a network namespace
    with its caller, where loopback is the correct bind; that deployment
    overrides `healthcheck:` on the service, which keeps the restart-driving
    signal honest for everyone else.

### Fixed

- A hand-built config with `oauth.jwt.tokenType` set to an **array** booted, and
  then rejected every token it was shown
  ([#164](https://github.com/o3co/auth.policy-verifier/issues/164)).

  `AppConfigSchema` types the key `z.string()`, so a config file carrying
  `tokenType = ["at+jwt"]` never started. `assertVerifyRouterJwtConfig` checked
  all three RFC 9068 fields with one presence test that accepts a non-empty list
  — correct for `issuer` and `audience`, which jose accepts as lists, and wrong
  for `tokenType`, which is the accepted `typ` header and a single value. The
  guard therefore let through a shape the schema refuses.

  The consequence was not a weakened check but a silent outage: jose lowercases
  the `typ` option to compare it against the token's header, which threw a bare
  `TypeError` off the array on **every** request. A `TypeError` is not a
  `JOSEError`, so the verifier judged it infrastructure-side and logged
  `jwt_verification_unavailable` at error level — the line #107 introduced to
  distinguish a JWKS outage from a bad token now pointing away from the config
  typo that caused it. The deployment answered `invalid_token` to every caller
  while reporting a provider problem.

  `tokenType` is now checked as a non-empty string at the guard, matching the
  schema. **Visible only to a JavaScript caller** building a config by hand:
  a `tokenType` array is refused at construction with
  `oauth.jwt.tokenType is required when …`, instead of booting into the failure
  above. TypeScript callers were already held to `tokenType: string` by
  `VerifyingJwtConfig`, and config files were already refused at parse.

  Found by the two-boundary parity table this issue added
  (`packages/server/src/__tests__/jwtConfigTwoBoundaryParity.test.mts`), which
  is the test AGENTS.md's "Two-Boundary Config Validation" section requires of a
  departure from its shared-check-function mechanism — and which had never been
  written for the one departure the section documents. Two implementations held
  in step by hand had drifted, as #157's numeric knobs had before them.

- The "How It Works" diagram in `README.md` and `README.ja.md` still put JWT
  verification first, contradicting the same file's own "Request Limits" section
  and the behaviour #118 shipped
  ([#125](https://github.com/o3co/auth.policy-verifier/issues/125)). The diagram
  is the first thing a client author reads, and it described the pre-#118
  ordering: a reader who took it at face value would have expected `401` for a
  malformed unauthenticated request, which is exactly the answer that changed.
  Body validation is now step 1, the remaining steps are renumbered, and the
  order is stated under the diagram rather than left to be inferred from it.
  Found while writing the #125 conformance suite.

- A decision response carried `subject: ""` for a token whose `sub` claim is
  present but empty, while the field's own documentation said it is absent when
  the token carries none — and while the audit line for the same decision had
  already dropped it
  ([#158](https://github.com/o3co/auth.policy-verifier/issues/158)).

  One value, two dispositions: a consumer joining a response to its `decision`
  log line found the subject in one and not the other. The response now omits
  the key, which is what `DecisionResponse.subject` (optional since it was
  written) already promised, and what an empty subject deserves — `subject: ""`
  names a subject that does not exist, and names the *same* non-existent one for
  every token without a `sub`. The route derives the subject once now and hands
  it to both the log line and the response, so the two cannot drift apart again.

  **Operator- and consumer-visible**: a client that read `subject` as a `string`
  for such a token now sees `undefined`. Client-credentials tokens with no `sub`
  at all were already answered this way, so a consumer handling that case
  correctly needs no change.

- The standalone template shipped a config that **denied every request**, and
  the smoke test did not notice because it exercised a different one
  ([#113](https://github.com/o3co/auth.policy-verifier/issues/113)).

  `templates/standalone/config/application.conf` enabled
  `ResourceActionPermissionRuleCollector` alongside the scope rule. That
  collector emits a `HasPermission` rule, rules are grouped by kind and every
  group must pass — and no collector in the shipped `attribute.collectors`
  produced permissions or roles. The permission group could not be satisfied by
  any token, so the scaffolded product answered deny to everything an operator
  ever asked it. The suite stayed green because `smoke.test.mts` assembled its
  own config with that collector left out: the one difference between the tested
  composition and the shipped one was the defect.

  **The shipped policy is now the token's `scope` claim and nothing else.** A
  request is allowed exactly when the bearer token carries
  `<action>:<resourceType>`, which `ResourceActionScopeRuleCollector` derives
  from the request. It is functional against any issuer that mints scopes with
  no authorization store to stand up first, and it is still fail-closed: a token
  carrying no scope or the wrong one is denied, and `rule.onEmptyRuleSet` stays
  `"deny"`. Nothing was granted by wildcard to make this work — the permission
  rule was removed, not satisfied.

  **For operators**, the change is visible: a deployment on the shipped
  `application.conf` went from denying everything to deciding on scopes. One that
  had already edited the file — the only way it could have worked — is
  unaffected, since a mounted or overlaid config replaces this one. A deployment
  that does want permission rules enables the rule collector **and** its
  supplier together; `application.conf` now carries that worked example beside
  the collector, and both READMEs state why one without the other is a verifier
  that denies everything.

  **The smoke test now boots from `config/application.conf`** through
  `loadAppConfig` — the same function `main.mts` calls — so the composition
  under test is the composition that ships, and the hand-built variant is gone.
  The HS256 secret, issuer and audience still come from the environment, as they
  must: the file deliberately carries no credential. One config in the file is
  still deliberately not the shipped one, the `allowBareScopeRewrite` opt-in, and
  it is derived from the shipped config so the key under test is the only thing
  that differs.

- `@o3co/create-auth-policy-verifier` scaffolded an **empty directory** whenever
  it was run the documented way. Its template-copy filter excluded any path
  containing a `node_modules` or `dist` segment, matched against the absolute
  path — and the scaffolder itself lives under `node_modules` when installed by
  `npm create` / `npx`, so the filter rejected every file of the template. It
  only ever worked from a source checkout. The exclusion is now judged relative
  to the template root, so build output inside the template is still skipped
  while the template itself is copied. The same latent bug in
  `create-app/scripts/copy-templates.mjs` was corrected too. Found while
  verifying [#119](https://github.com/o3co/auth.policy-verifier/issues/119)'s
  Docker build end to end.
- The scaffolder's printed next steps said `npm install` for a project whose
  `packageManager` is pnpm and whose lockfile is `pnpm-lock.yaml`; installing
  with npm would have ignored that lockfile and written a `package-lock.json`
  the image does not use. They now say `pnpm`.

[#108]: https://github.com/o3co/auth.policy-verifier/issues/108
