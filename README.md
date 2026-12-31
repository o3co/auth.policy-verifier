# auth.policy-verifier

Last updated: 2026-12-31

[![CI](https://github.com/o3co/auth.policy-verifier/actions/workflows/ci.yml/badge.svg)](https://github.com/o3co/auth.policy-verifier/actions/workflows/ci.yml)
[![npm](https://img.shields.io/npm/v/@o3co/auth.policy-verifier.core)](https://www.npmjs.com/package/@o3co/auth.policy-verifier.core)
[![codecov](https://codecov.io/gh/o3co/auth.policy-verifier/graph/badge.svg)](https://codecov.io/gh/o3co/auth.policy-verifier)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue)](LICENSE)

> This repository handles **authorization decision** in the three-layer separation of concerns ([authentication & token issuance](https://github.com/o3co/auth.provider) / authorization decision / [authorization enforcement](https://github.com/o3co/protobuf.interceptors)) of the [auth](https://github.com/o3co/auth) stack.

Attribute-based access control (ABAC) engine for microservice authorization. Receives a JWT + resource + action, evaluates collector-driven rules, and returns allow/deny. No policy DSL required — authorization logic is composed in TypeScript.

- Drop-in replaceable with OPA or Cedar — [protobuf.interceptors](https://github.com/o3co/protobuf.interceptors) can route to this service, OPA, or Cedar Agent via a common `VerifierEndpoint` interface
- Runs as an HTTP sidecar — swapping engines is a config change, not a code change
- Configurable JWT verification — HS256, RS256, ES256, ES384, EdDSA, ML-DSA with JWKS or direct public key

## Responsibility

**Role.** The authorization *decision* point of the [auth](https://github.com/o3co/auth)
stack. A calling service — typically the enforcement layer
([protobuf.interceptors](https://github.com/o3co/protobuf.interceptors)) — sends a
subject token plus the `resource`, `action` and optional `context` it is about to
act on, and gets back `allow` / `deny` with a structured `reason`.

**Owns:**

- authenticating the subject through the configured token authenticator
  (`oauth.authenticator`) — the built-in one verifies a bearer JWT (signature,
  `iss`, `aud`, `typ`, `exp` / `iat`) against the keys and issuer the deployment
  configures, and a module can register another (introspection, an IdP SDK, a
  gateway's attestation);
- gathering the facts a decision needs (attribute collectors) and the rules that
  apply (rule collectors), and evaluating them — OR within a rule group, AND across
  groups, fail-closed;
- the wire contract of `POST /verify` and `POST /verify/batch`, and the decision
  log and metrics that make each answer explainable afterwards.

**Does not own:**

- token issuance — [auth.provider](https://github.com/o3co/auth.provider) (or the
  deployment's IdP) mints the tokens; this repo only authenticates what it is handed;
- enforcement — acting on the answer (refusing the call) is the caller's job;
- what an operation means — the caller decides which `resource` / `action` a call
  maps to and what goes in `context`;
- a policy or permission store — facts come from collectors; a deployment that
  keeps permissions in its own store writes a collector that reads it.

**Why a separate service.** The decision is a replaceable component: the
enforcement layer reaches it through a common `VerifierEndpoint`, so it can be
swapped for OPA or a Cedar Agent without touching callers.

## How It Works

```text
POST /verify
Authorization: Bearer <jwt>
{"resource": "project:1", "action": "read"}

  ┌──────────────────────────────────────────────────┐
  │                  /verify handler                  │
  │                                                   │
  │  1. Validate body (bounds, grammar, keys)         │
  │                                                   │
  │  2. Verify JWT (shared secret or public key)      │
  │                                                   │
  │  3. AttributeCollectors (parallel)                │
  │     ├─ PayloadScopeCollector → scopes from JWT    │
  │     ├─ PayloadSubjectIdCollector → subject ID     │
  │     └─ (custom collectors...)                     │
  │                                                   │
  │  4. RuleCollectors (parallel)                     │
  │     ├─ ResourceActionScopeRuleCollector           │
  │     │   → HasScope("read:project")                │
  │     └─ (custom rule collectors...)                │
  │                                                   │
  │  5. Evaluate                                      │
  │     OR within rule group, AND across groups        │
  │     every group runs → structured reason           │
  │                                                   │
  │  → 200 {"decision": "allow",  "reason": {...}}    │
  │  → 403 {"decision":"deny","code":…,"reason":{…}} │
  └──────────────────────────────────────────────────┘

POST /verify/batch — the same contract, N decisions per round trip
{"decisions": [{"resource": "project:1", "action": "read"}, …]}
  → 200 {"decisions": [{…}, …]}   (order preserved; 200 even if all deny)
```

Step 1 runs **before** step 2: a malformed body is `400 invalid_request` whether or not a credential
was presented, and no collector runs for a request that was refused on its body. See
[Request Limits](#request-limits) for why that order, and what an anonymous caller learns from it.
The whole wire contract — every status, code and response key above — is pinned by
[`tests/integration/src/conformance/`](tests/integration/src/conformance/), whose fixtures are JSON
so the enforcement layer can implement against the same table.

## Features

- **Collector pattern** — Attributes and rules are gathered by composable collectors, not a static policy file. Add custom collectors for any attribute source (database, external API, JWT claims).
- **A decision contract, not a boolean** — every request is `(subject, resource, action, context)` and every answer carries a structured `reason` naming each rule group and how it came out, so "why was this denied" is answerable without re-running the pipeline. `POST /verify/batch` decides many resources in one round trip.
- **Configurable JWT verification** — HS256 (shared secret), RS256/ES256/ES384/EdDSA/ML-DSA (JWKS URI or direct public key). Config lives under `oauth.jwt`, deliberately symmetric with [auth.provider](https://github.com/o3co/auth.provider)'s — see [Configuration](#configuration) for what the namespace means on a verifier.
- **RFC 9068 §4 token validation** — `iss`, `aud` and the `typ` header are checked alongside the signature, so an `id_token`, refresh token or logout token signed with the same key, or a token minted for another service, is rejected. `issuer` and `audience` are required whenever `mode = "verify"` (the default).
- **Bounded token lifetime** — `exp` and `iat` are **required**, not merely honoured when present, and `maxTokenAgeSeconds` caps how long after issuance a token is accepted whatever `exp` its issuer chose. A token minted or forged without an expiry is refused rather than accepted forever. `clockToleranceSeconds` (0 by default, capped at 300) is the skew allowance. Every one of these applies in `insecure-decode` mode too, so the two modes never disagree about the same token.
- **JWKS support** — Point `jwksUri` at auth.provider's `https://.../.well-known/jwks.json` for automatic key rotation. The endpoint must be TLS-protected (loopback hosts excepted for local development), and the fetch is bounded by an operator-set timeout, cooldown and cache age so a provider outage cannot stall the decision path.
- **Answerable in production** — one structured `decision` event per decision (subject, resource, action, the rule that decided, request id, latency) and a Prometheus `/metrics` endpoint with allow/deny counters. Every metric label is bounded; the bearer token, the claim set beyond `sub`, and the caller's `context` never reach the log. See [Observability](#observability).
- **Pluggable architecture** — Module system for registering custom collectors, rules, and resource parsers via factories.
- **No DSL lock-in** — Authorization logic is TypeScript; no DSL is ever required. Cedar is available as an *optional co-resident language* ([`packages/cedar`](packages/cedar/)): the real Cedar evaluator runs as one rule group beside your TypeScript rules, deciding over collector-gathered facts with no entity store to build or sync — in-process via [`packages/cedar-wasm`](packages/cedar-wasm/), or out of process against a cedar-agent through the same port — a dependency choice per deployment, with a measured sizing table in `packages/cedar`. Whichever language you choose, the topology doesn't bind you — the same `.cedar` files later load unchanged into an embedded evaluator, or into a Cedar Agent when laid out one policy per file, and [protobuf.interceptors](https://github.com/o3co/protobuf.interceptors) can still swap the whole backend for OPA or Cedar behind the common `VerifierEndpoint`. That both evaluators answer as Cedar itself does is measured against the official `cedar` CLI on a fixture corpus ([`cedar-cli-equivalence.test.mts`](tests/integration/src/cedar-cli-equivalence.test.mts), #198, #284): the in-process one against the CLI at its pinned Cedar, the out-of-process one against a real cedar-agent and the CLI of the Cedar that agent runs.

## When to choose this

- Policy authors are developers, and you don't want to learn a DSL → **this**
- You want Cedar's policy language without building and syncing an entity store → **this, with [`packages/cedar`](packages/cedar/)**; when you outgrow it (hierarchy traversal, an entity store), the same `.cedar` files move to a full Cedar deployment unchanged
- Policies are edited by non-developers, or you need formal verification over the whole policy surface → **[Cedar](https://www.cedarpolicy.com/)**
- You need org-wide policy infrastructure with a large built-in operator surface → **[OPA](https://www.openpolicyagent.org/)**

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

The HS256 secret must carry at least **32 bytes (256 bits)** of key material or the process refuses to boot — see [Rotating the HS256 secret](#rotating-the-hs256-secret). Use the same value auth.provider signs with, and name how both sides read it — see [How the secret string is read](#how-the-secret-string-is-read).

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

Filtering a list is one round trip, not one per resource:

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

## Architecture

```text
templates/standalone ─→ server ───→ core
                     ├─→ builtins ─→ core
                     └─→ core
cedar-wasm ─→ cedar ─→ core            (optional; a composition opts in)
create-app  ── copies templates/standalone; imports no package
```

- **core** — Types, `evaluate()`, `AttributePipeline`, `RulePipeline`, Module infrastructure. No runtime dependencies. Engine-neutral input: core consumes `(subject, resource, action, requestContext)` where `subject` is an attribute bag — it never sees a JWT. The default server populates the bag from verified JWT claims; that mapping lives at the server's edge, which is what keeps the engine swappable.
- **builtins** — Built-in collectors (scope, permission, role, subject ID), rules (HasScope, HasPermission, attribute comparison rules), DotNotation resource parser. Does not depend on server. See [`docs/extending.md`](docs/extending.md) for writing custom rules and collectors.
- **server** — Express HTTP server, `createApp()`, `POST /verify` route, JWT key resolution, config schema. Does not depend on builtins.
- **cedar** — Optional Cedar policy evaluation as one rule group, behind the `CedarEngine` port; also ships the out-of-process `http` engine that talks to a cedar-agent. Depends on core only.
- **cedar-wasm** — The in-process Cedar engine (`@cedar-policy/cedar-wasm`), registered behind cedar's port when imported.
- **standalone** — Composition root: reads HOCON config, selects modules, starts the server.
- **create-app** — The `npx` scaffolder that copies `templates/standalone` into a new project.

### Package map

Why each package is its own package — the boundary each one holds:

| Package | Role | Why separate |
| --- | --- | --- |
| core | Contract and evaluator every other package builds on | Zero runtime dependencies, so collectors, rules and engines can depend on it without pulling in Express, JWT or metrics libraries |
| builtins | Ready-made collectors, rules and resource parser | Replaceable: depends on core only, and server does not depend on it (dev-only, for tests), so a deployment can drop it or supply its own |
| server | HTTP and token edge: `createApp`, routes, JWT verification, config schema, metrics | The only library package that brings in `express`, `jose`, `prom-client` and `zod`; keeping them here keeps core engine-neutral |
| cedar | Cedar as an optional rule group, behind a `CedarEngine` port | Opt-in: nothing of Cedar loads unless a deployment imports it, and its vocabulary stays out of core |
| cedar-wasm | In-process Cedar evaluator | Which evaluator runs is a dependency choice; the ~12 MB wasm module is paid only by deployments that import it |
| templates/standalone | Composition root and starting point for a deployment | Holds the per-deployment choices (modules, config, logger, shutdown, Docker); private, copied rather than imported |
| create-app | Scaffolder CLI | Published on its own with a `bin` so it runs via `npx`; carries its own copy of the template |

## Packages

| Package | npm | Description |
| --- | --- | --- |
| [`packages/core`](packages/core/) | `@o3co/auth.policy-verifier.core` | Types, evaluate, pipelines, Module infrastructure |
| [`packages/builtins`](packages/builtins/) | `@o3co/auth.policy-verifier.builtins` | Built-in collectors, rules, resource parser |
| [`packages/cedar`](packages/cedar/) | `@o3co/auth.policy-verifier.cedar` | Optional Cedar policy evaluation, one rule group per policy set, behind a `CedarEngine` port — no evaluator of its own |
| [`packages/cedar-wasm`](packages/cedar-wasm/) | `@o3co/auth.policy-verifier.cedar-wasm` | The in-process Cedar engine (`@cedar-policy/cedar-wasm`); importing it registers it |
| [`packages/server`](packages/server/) | `@o3co/auth.policy-verifier.server` | Express server, `createApp`, `POST /verify`, JWT key resolver |
| [`templates/standalone`](templates/standalone/) | — | Deployable server template (composition root) |
| [`create-app`](create-app/) | `@o3co/create-auth-policy-verifier` | CLI scaffolder |

Each package's README states its role and boundaries. Inside the packages, these
pages map the source directory by directory — read the one for the directory you
are changing:

- [`packages/core/src/README.md`](packages/core/src/README.md) — the engine core
- [`packages/builtins/src/collectors/README.md`](packages/builtins/src/collectors/README.md) — built-in attribute collectors
- [`packages/builtins/src/rules/README.md`](packages/builtins/src/rules/README.md) — built-in rules and rule collectors
- [`packages/server/src/README.md`](packages/server/src/README.md) — the server's source layout
- [`packages/server/src/decision/README.md`](packages/server/src/decision/README.md) — the per-request decision pipeline
- [`packages/server/src/routes/README.md`](packages/server/src/routes/README.md) — the HTTP routes
- [`packages/cedar/src/README.md`](packages/cedar/src/README.md) — the Cedar port, engines and module

## Evaluation Logic

Rules are grouped by `ruleType` (e.g., "scope", "permission"):

- **Within a group:** OR — any single passing rule satisfies the group
- **Across groups:** AND — every group must be satisfied

Every group is evaluated, including groups after the first failing one, and the
decision carries a `reason` listing each group, whether it passed, and — as
`evaluated` — every rule that actually ran in that group, in order. A passing
group stops at its first passing rule and names it again as `satisfiedBy`; a
failing group ran every alternative. Stopping at the first failure cannot say
which of the remaining groups would also have failed, which is the question a
deny explanation exists to answer. Rules are pure predicates over attributes by
contract, so running them all is safe. The `code` / `message` on a deny still
come from the first failing group, unchanged.


Empty rule set → **deny**. A request that collects no rule was never authorized by anything, so the
engine denies it with `no_applicable_rule` — matching the implicit-deny semantics of OPA / OpenFGA /
Cedar. `rule.onEmptyRuleSet = "allow"` is an explicit per-deployment opt-out that makes the engine
fail-open; set it only when authorization is enforced elsewhere. Booting with no rule collector
configured at all is rejected. A rule marked `restricts` only narrows what the other rules
allow and is no authorization by itself: a request that collects only restricting rules is
denied the same way, and under `"allow"` is held to them.

### Built-in Rule Types

| Rule | Generated by | Matches |
| --- | --- | --- |
| `HasScope("read:project")` | `ResourceActionScopeRuleCollector` | JWT `scope` claim contains `read:project` |
| `HasPermission("project:1.perm:read")` | `ResourceActionPermissionRuleCollector` | User permissions/roles include matching pattern (supports `*` wildcards) |

A rule collector is only half a policy: groups are ANDed, so one enabled without
the attribute collector that feeds it is a group nothing can satisfy — a verifier
that denies every request. Pair `ResourceActionPermissionRuleCollector` with a
collector writing `permissions` / `roles` in the same edit.

### Built-in Attribute Collectors

| Collector | Reads | Writes |
| --- | --- | --- |
| `PayloadScopeCollector` | JWT `scope` claim | `scopes` |
| `PayloadSubjectIdCollector` | JWT `sub` claim | `userId` |
| `StaticPermissionCollector` / `StaticRoleCollector` | config constants | `permissions` / `roles` |
| `RequestContextAttributeCollector` | declared fields of the request `context` | the operator's own keys |
| `PayloadClaimAttributeCollector` | declared claims of the verified subject (`o.rol`, `https://example.com/roles`, …) | the operator's own keys, or core's five |

## Accepting tokens from an external IdP

The built-in bearer-JWT path is pinned to RFC 9068 as [auth.provider](https://github.com/o3co/auth.provider) emits it — `iss`, `aud`, an `at+jwt` header — and most external IdPs deviate from one of those. Two knobs cover the common shapes without a custom authenticator; when they do not, register one (see [docs/extending.md — Writing a token authenticator](docs/extending.md#writing-a-token-authenticator)).

| IdP token | what differs | `oauth.jwt` |
| --- | --- | --- |
| Clerk session token | no `aud`; the app is bound in `azp`; `typ: JWT` | `algorithm = RS256`, `jwksUri = https://<frontend-api>/.well-known/jwks.json`, `issuer = https://<frontend-api>`, `audienceClaim = "azp"`, `audience = "https://app.example"`, `tokenType = "JWT"` |
| Okta custom authorization server | `typ` is `JWT`; scopes are the `scp` array | `algorithm = RS256`, `jwksUri = https://<org>.okta.com/oauth2/<as>/v1/keys`, `issuer` / `audience` as configured on the server, `tokenType = "JWT"`. Scopes arrive as the `scp` array: `PayloadScopeCollector { claim = "scp" }` and `ResourceActionScopeRuleCollector { claim = "scp" }` (see the collectors below) |
| Cognito access token | no `typ` header; the app is bound in `client_id`, not `aud` | `algorithm = RS256`, `jwksUri = https://cognito-idp.<region>.amazonaws.com/<pool>/.well-known/jwks.json`, `audienceClaim = "client_id"`, `audience = "<app client id>"`, `tokenType = "*"` |

Once the signature verifies, the collectors have to find what the rules read. The builtins read `scope` (a space-delimited string), `sub`, and the client from `client_id` and `azp` when they agree; an external IdP puts scopes and roles elsewhere:

```hocon
attribute {
  collectors = [
    { collector = "PayloadScopeCollector", claim = "scp" }          # Okta: scopes are the `scp` array
    { collector = "PayloadSubjectIdCollector" }
    { collector = "PayloadClaimAttributeCollector"
      attributes = [
        { from = "o.rol", to = "roles", type = "string[]" }         # Clerk: org role
        { from = "https://example.com/roles", to = "roles", type = "string[]" }  # Auth0: namespaced claim
      ] }
  ]
}
rule {
  collectors = [ { collector = "ResourceActionScopeRuleCollector", claim = "scp" } ]
}
```

Keep `claim` identical on `PayloadScopeCollector` and `ResourceActionScopeRuleCollector`: under `scopeless = "skip"` a mismatch treats a token that does carry scopes as scopeless and drops the scope rule.

`audienceClaim` moves the audience check to the named claim; it never removes it, and `audience` stays required, so a token minted for another app is still refused. Three things to get right:

- **With `audienceClaim` set to anything but `aud`, `aud` is not consulted at all.** A token whose `aud` names another resource server passes if the named claim matches — `azp` names the *client*, and every backend one frontend talks to shares it. Use it only for issuers that emit no `aud` (a Clerk session token, a Cognito access token). For an issuer that does emit `aud` — Okta, Auth0, a Clerk JWT template that sets one — keep the default and pin `audience` to your API identifier.
- **`tokenType = "*"` must be exactly `*`** (`application/*` pins that literal and refuses every token). With `typ` unpinned nothing tells an access token from an id_token or logout token signed by the same key, so **`audience` must never be an OIDC client id** — an id_token for that client would satisfy it. Use a distinct API identifier, or an `audienceClaim` that id_tokens lack (Cognito's id_token carries `aud`, not `client_id`).
- **Bind and map only claims the IdP populates from its own registration or admin data.** A signed claim is not a trusted one if the user can write it: Clerk's `unsafe_metadata` and Auth0's `user_metadata` are user-editable, and a claim minted from them must reach neither `audienceClaim` nor a `PayloadClaimAttributeCollector` mapping.

Opaque tokens — Okta's org authorization server, Auth0 without an `audience` — cannot be verified locally at all and need an introspection authenticator.

## Configuration

The `oauth` namespace (env prefix `OAUTH_JWT_*`) is this module's credential layer: how the verifier authenticates the subject before any rule runs. The verifier implements no OAuth flow — the name is a mapping, not a claim of ownership: the keys are deliberately symmetric with [auth.provider](https://github.com/o3co/auth.provider)'s `oauth { jwt { … } }`, so one deployment addresses both sides of the token boundary with one vocabulary. The claim-level half of that boundary is specified in the umbrella's [claims-contract](https://github.com/o3co/auth/blob/develop/docs/claims-contract.md); the keys here are the key-distribution half.

HOCON config with environment variable overrides:

```hocon
http {
  port = 3000
  port = ${?HTTP_PORT}
}

oauth {
  # Which token authenticator establishes the subject. "jwt" (the default)
  # is the built-in bearer-JWT path configured by the block below; any other
  # name must have been registered by a module — see docs/extending.md,
  # "Writing a token authenticator". With another name, `jwt` must be omitted —
  # that authenticator's keys go under its own sub-block (oauth.<name> { … }).
  authenticator = "jwt"
  authenticator = ${?OAUTH_AUTHENTICATOR}
  jwt {
    algorithm = "HS256"           # HS256 | RS256 | ES256 | ES384 | EdDSA |
                                  # ML-DSA-44 | ML-DSA-65 | ML-DSA-87
    algorithm = ${?OAUTH_JWT_ALGORITHM}

    # ---- HS256 only. Keep exactly one of these two groups. --------------
    secret = ${?OAUTH_JWT_SECRET}            # >= 32 decoded bytes — `openssl rand -hex 32`
    secretEncoding = ${?OAUTH_JWT_SECRET_ENCODING} # how secret is read as key bytes: utf8 (default) | hex | base64
    kid = ${?OAUTH_JWT_KID}                  # names the secret above; unset means the token header is not consulted
    # previousSecrets — retired secrets still inside their overlap window,
    # max 3. Omitted here on purpose: the key is REFUSED at boot under
    # RS256/ES256/ES384/EdDSA/ML-DSA, an empty list included, so it must not sit in a
    # snippet meant to be copied for any algorithm. Add it only under HS256:
    #   previousSecrets = [
    #     { kid = "v0", secret = ${?OAUTH_JWT_PREVIOUS_SECRET}, expiresAt = "2026-09-01T00:00:00Z" }
    #   ]

    # ---- RS256 / ES256 / ES384 / EdDSA / ML-DSA only ----------------------------
    jwksUri = ${?OAUTH_JWT_JWKS_URI}         # https required, e.g. https://auth-provider/.well-known/jwks.json
    jwksTimeoutMs = 5000                     # JWKS fetch bounds — abort after
    jwksCooldownMs = 30000                   # minimum spacing between fetches
    jwksCacheMaxAgeMs = 600000               # cache lifetime of a fetched JWKS
    publicKey = ${?OAUTH_JWT_PUBLIC_KEY}     # PEM string
    publicKeyPath = ${?OAUTH_JWT_PUBLIC_KEY_PATH}  # or file path

    # ---- every algorithm -------------------------------------------------
    issuer = ${?OAUTH_JWT_ISSUER}           # required when mode = "verify" — RFC 9068 §4 iss
    audience = ${?OAUTH_JWT_AUDIENCE}       # required when mode = "verify" — RFC 9068 §4 aud
    tokenType = "at+jwt"                     # accepted typ header
    tokenType = ${?OAUTH_JWT_TOKEN_TYPE}
    # `tokenType = "*"` pins nothing — any typ, or none — for issuers whose tokens carry no typ header
    audienceClaim = "aud"                    # claim the audience is read from: "azp" (Clerk), "client_id" (Cognito)
    audienceClaim = ${?OAUTH_JWT_AUDIENCE_CLAIM}
    maxTokenAgeSeconds = 86400               # ceiling on now - iat; makes iat required
    clockToleranceSeconds = 0                # skew allowance, 0–300; 60 matches the provider
    mode = "verify"                          # "verify" (default) | "insecure-decode" (test-only)
    mode = ${?OAUTH_JWT_MODE}
  }
}

attribute {
  collectors = [
    { collector = "PayloadScopeCollector" }
    { collector = "PayloadSubjectIdCollector" }
    # Promotes declared fields of the request body's `context` into attributes.
    # Nothing undeclared is promoted, and a value that does not match its
    # declared type is dropped.
    { collector = "RequestContextAttributeCollector"
      attributes = [
        { from = "tenant.id", to = "tenantId" }
        { from = "groups", type = "string[]" }
      ] }
  ]
}

rule {
  onEmptyRuleSet = "deny"       # deny | allow — decision when no granting rule is collected
  onEmptyRuleSet = ${?RULE_ON_EMPTY_RULE_SET}
  collectors = [
    { collector = "ResourceActionScopeRuleCollector" }
  ]
}

resource {
  parser = DotNotationResourceParser
}

verify {
  maxBatchSize = 50             # cap on POST /verify/batch entries
  maxBatchSize = ${?VERIFY_MAX_BATCH_SIZE}
  maxBodyBytes = 65536          # JSON body ceiling; over it → 413 payload_too_large
  maxBodyBytes = ${?VERIFY_MAX_BODY_BYTES}
  maxResourceLength = 512       # characters in `resource`
  maxResourceLength = ${?VERIFY_MAX_RESOURCE_LENGTH}
  maxActionLength = 64          # characters in `action`
  maxActionLength = ${?VERIFY_MAX_ACTION_LENGTH}
  maxContextEntries = 64        # properties + array elements in `context`, at every depth
  maxContextEntries = ${?VERIFY_MAX_CONTEXT_ENTRIES}
  maxContextValueLength = 1024  # characters in any `context` string, keys included
  maxContextValueLength = ${?VERIFY_MAX_CONTEXT_VALUE_LENGTH}

  # Bounds on the collector fan-out both pipelines run per decision (#115).
  # Exceeding any of them DENIES the decision — a partial answer is never
  # returned. See "Collector deadlines" below.
  collectorTimeoutMs   = 2000   # one collector's own budget
  collectorTimeoutMs   = ${?VERIFY_COLLECTOR_TIMEOUT_MS}
  collectorDeadlineMs  = 5000   # the whole fan-out, per pipeline
  collectorDeadlineMs  = ${?VERIFY_COLLECTOR_DEADLINE_MS}
  collectorConcurrency = 8      # collectors in flight at once
  collectorConcurrency = ${?VERIFY_COLLECTOR_CONCURRENCY}

  # Bounds on asynchronous rules (an out-of-process policy engine, #225), which
  # run after both collects. Overrun DENIES with rule_timeout. See "Rule
  # deadlines" below.
  ruleTimeoutMs        = 2000   # one asynchronous rule's own budget
  ruleTimeoutMs        = ${?VERIFY_RULE_TIMEOUT_MS}
  evaluateDeadlineMs   = 5000   # all of a decision's asynchronous rules together
  evaluateDeadlineMs   = ${?VERIFY_EVALUATE_DEADLINE_MS}

  batchConcurrency     = 8      # batch entries decided at once (#183)
  batchConcurrency     = ${?VERIFY_BATCH_CONCURRENCY}

  # Whether the decision RESPONSE carries each policy-backed rule's evaluation —
  # its status, the policy revision it evaluated (#244) and, for a completed
  # answer, the policies that determined it (#199). The `decision` log event
  # always does. See "Recording which policy revision decided" below.
  evaluationInResponse = "omit" # or "include"
  evaluationInResponse = ${?VERIFY_EVALUATION_IN_RESPONSE}
}
```

### Request Limits

Every input a caller controls is bounded, and each bound is one of the knobs above. `maxBodyBytes`
is the outer envelope — `express.json()`'s limit, below Express's unstated 100 KB default — and it
is what binds first on a large batch, since the per-field limits bound *one* entry rather than N of
them. `maxContextEntries` counts every property and every array element in the whole `context`
tree, so nesting is bounded rather than forbidden (`RequestContextAttributeCollector` reads dot
paths such as `tenant.id`); because each level of nesting costs at least one entry, it bounds the
depth too.

Three refusals are worth stating outright:

- **Whitespace in `resource` or `action` is refused, not trimmed** — the doctrine the resource
  grammar already applies, extended to `action` and to a deployment that registered its own parser.
  Both are concatenated into the `{action}:{resourceType}` scope an issuer has to have granted, and
  RFC 6749 §3.3 makes space the delimiter between scope values.
- **Unknown properties are refused** — `{"resource": "project:1", "action": "read", "subject": "admin"}`
  is `400 invalid_request` rather than a decision with the `subject` quietly ignored. The subject
  comes from the verified token and never from the body; refusing is how a caller finds that out.
- **The body is validated before the token is verified**, so a malformed request is `400` whether or
  not a token was presented. The body checks are bounded by the limits above, while verifying a
  token is the half that can reach the network. An anonymous caller therefore learns whether a body
  was well-formed; `http.callerAuth` is the gate for a deployment that must not disclose even that.

A body the parser itself refuses answers the same deny envelope as everything else — the endpoint
never falls back to Express's HTML error page:

```json
{"decision": "deny", "code": "invalid_request", "message": "Request body is not valid JSON"}
```

That is `400` for malformed JSON, `413 payload_too_large` over `maxBodyBytes`, and
`415 unsupported_media_type` for a content type or charset it cannot read. The example above is the
response body verbatim; `verifyInputValidation.test.mts` asserts that this exact line appears in
`README.md`, `README.ja.md` and `CHANGELOG.md` and parses to what the endpoint emits, so the three
copies cannot drift from the code or from each other.

### Collector deadlines

Attribute and rule collectors are the layer that talks to databases and HTTP APIs, so they are the layer that can stall. Every fan-out is bounded three ways, and the bounds are on by default — a deployment that configures nothing still gets them:

| Knob | Default | What it bounds |
| --- | --- | --- |
| `verify.collectorTimeoutMs` | `2000` | how long one collector may take. The budget starts when that collector starts, so queueing behind the concurrency cap does not spend it |
| `verify.collectorDeadlineMs` | `5000` | how long a whole fan-out may take, per pipeline. Catches the case where nothing overran its own budget but the total still did |
| `verify.collectorConcurrency` | `8` | how many collectors run at once, per pipeline, per decision. More than any realistic collector set, so it changes nothing until a dependency slows down and work starts piling up |
| `verify.batchConcurrency` | `8` | how many of a batch's entries are decided at once (#183). The three bounds above are per decision; this bounds their product with the batch, and it is what a deployment raises if a full batch's wall time matters more than its fan-out ceiling |

Every collector is handed an `AbortSignal` on `CollectorContext.signal`; it aborts when that collector's budget runs out, when the pipeline's deadline does, when a sibling collector has already failed the decision, or when the caller went away. Pass it to whatever the collector waits on — `fetch(url, { signal: context.signal })` — so the outbound work is actually cancelled and not merely stopped being waited for.

**Exceeding a bound denies.** The decision is answered `403` with `code: "collector_timeout"` and an empty `reason.groups`; the details go to the `collector_timeout` log line rather than to the caller — which names the collector, and counts it in `auth_collector_failures_total` (see [Failure events](#failure-events)). It is deliberately not a `5xx` and deliberately not "decide with what we collected in time": a short rule list is a *weaker policy*, and an empty one is an **allow** wherever `rule.onEmptyRuleSet = "allow"` is set — so the evaluator is never reached at all. In a batch the bound is per decision, so one entry timing out denies that entry and leaves the rest decided.

### Rule deadlines

An asynchronous rule (`AsyncRule`, #225) asks an out-of-process policy engine, so evaluation has the same two kinds of bound a fan-out has:

| Knob | Default | What it bounds |
| --- | --- | --- |
| `verify.ruleTimeoutMs` | `2000` | how long one asynchronous rule may take to answer |
| `verify.evaluateDeadlineMs` | `5000` | how long all of a decision's asynchronous rules may take together. Rule groups run one after another, so the per-rule budget cannot bound the phase; a rule runs under whichever of the two ends first, and none starts once the phase is spent |

Overrun denies with `403` and `code: "rule_timeout"`. Synchronous rules do no I/O and are not timed. The rule's signal also aborts when the caller closes the connection.

### Resource String Format (DotNotation)

```text
"project:1"               → resourceType: "project",         resourceId: "1"
"project:1.member:2"      → resourceType: "project.member",  resourceId: "2"
"project:1.member"        → resourceType: "project.member",  resourceId: undefined
"project_member:2"        → resourceType: "project_member",  resourceId: "2"
```

The grammar is `segment *( "." segment )` where `segment = type [ ":" id ]`, and a type or id is one
or more characters of RFC 6749 `NQCHAR` less `.` and `:` (printable ASCII except space, `"`, `\`,
`.` and `:`). `resourceType` is the segment types joined with `.` — the separator is preserved, so
the nested type `a.b` and the flat type named `a_b` stay distinct.

Anything else is refused with `400 invalid_request` rather than repaired: empty segments (`a..b`),
a second `:` in a segment (`a:1:2` is not truncated to `a:1`), and surrounding or inner whitespace
(`  a:1  ` is not trimmed). `resourceType` is the authorization namespace the scope rules use, so a
parser that guessed at malformed input could hand a caller a grant written for a different resource.

## Connecting to auth.provider

The claim-level contract — which claims auth.provider writes and this verifier reads, and what each side means by them — is specified in the umbrella's [docs/claims-contract.md](https://github.com/o3co/auth/blob/develop/docs/claims-contract.md). This section covers the key-distribution half.

When auth.provider uses asymmetric JWT signing (RS256/ES256/EdDSA), point the policy-verifier's `jwksUri` at the provider's JWKS endpoint:

```hocon
oauth.jwt {
  algorithm = "RS256"
  jwksUri = "https://auth-provider:3000/.well-known/jwks.json"
}
```

The policy-verifier fetches and caches the public keys automatically via jose's `createRemoteJWKSet`, bounded by `jwksTimeoutMs` / `jwksCooldownMs` / `jwksCacheMaxAgeMs`.

**When the keys a token needs are not cached and cannot be fetched, the token is answered `503 verification_unavailable`, not `401 invalid_token`.** A token whose key is still cached verifies through an outage until the cached set is `jwksCacheMaxAgeMs` old (default 10 minutes); after that, every token that reaches key resolution against the JWKS answers `503` until a fetch succeeds (one refused before it, such as a malformed JWT or a disallowed `alg`, is still `401 invalid_token`). The fetch failing or timing out, the endpoint answering something that is not a JWKS, and any other failure that is not about the token itself all mean the verifier could not tell whether the token is good. `invalid_token` would send a client to drop a token that may be fine and sign in again, usually against the provider that is down, so an enforcement layer gets the distinct code and can answer "could not verify" instead. Nothing is allowed either way. A key set that was fetched and has no key for the token's `kid` has answered, so within the refetch cooldown that token is `401 invalid_token`; past it, an unknown `kid` fetches the set again, and a fetch that fails is `503`. The verifier logs a `503` as `jwt_verification_unavailable` at error and a `401` as `jwt_token_rejected` at warn.

**The JWKS URI must be `https://`.** Every key that endpoint serves can verify tokens this deployment accepts, so its identity is the entire trust anchor and TLS is what establishes it; over plaintext, anyone on the network path — or holding a DNS answer — substitutes their own signing key and mints tokens that verify. Plaintext `http://` is accepted only for loopback hosts (`localhost`, `127.0.0.0/8`, `[::1]`), where there is no network path to sit on; that carve-out is for local development and tests. A service reached by container or DNS name (`http://auth-provider:3000`) is **not** loopback and is rejected at config-parse time — put a TLS terminator in front of the provider, or share the public key directly with `publicKey` / `publicKeyPath`.

For HS256, both services share the same secret:

```hocon
oauth.jwt {
  algorithm = "HS256"
  secret = ${OAUTH_JWT_SECRET}
}
```

**Every HS256 secret must carry at least 32 bytes (256 bits) of key material**, and a shorter one is refused at boot rather than at the first request. HS256 is symmetric: the value that verifies a token is the value that signs one, so guessing it is not read access, it is the ability to mint tokens for any subject. RFC 7518 §3.2 requires a key at least as wide as the hash output, and auth.provider enforces the same floor on the same value.

Generate one with `openssl rand -hex 32` (or `openssl rand -base64 32`). The measurement is on **decoded** material, at the smallest plausible reading:

| Value | Reads as | Verdict |
| --- | --- | --- |
| `openssl rand -hex 32` — 64 hex characters | 32 bytes | passes |
| `openssl rand -hex 16` — 32 hex characters | 16 bytes | refused |
| `openssl rand -base64 32` — 43 characters + `=` | 32 bytes | passes |
| 32 random alphanumerics | 24 bytes (a base64 body) | refused |
| a 32-character passphrase with punctuation | 32 bytes | passes |

Length is all this can see: a 40-character English sentence measures 40 bytes and carries far less. Generate the secret randomly; the check is a floor, not a review.

The floor applies to `secret` and to every entry of `previousSecrets` below, in one rule — a retired secret verifies for its whole overlap window, so it can mint tokens exactly as the current one can.

### How the secret string is read

`oauth.jwt.secretEncoding` (`OAUTH_JWT_SECRET_ENCODING`) says how each configured secret string becomes the HMAC key bytes. It applies to `secret` and to every `previousSecrets[].secret`. Any value but the three below refuses boot, under every algorithm and mode, so a typo is never read as the default.

| `secretEncoding` | The key bytes are | Refused at boot when |
| --- | --- | --- |
| `utf8` (default) | the string's own UTF-8 bytes | never refused for its form (any string has UTF-8 bytes); this is the reading every earlier release applied |
| `hex` | the bytes the string spells in hex | the value is not whole bytes of hex |
| `base64` | the bytes the string spells in standard base64 | the value is not padded standard base64 |

The 32-byte floor is judged on those bytes: 64 hex characters are 32 bytes under `hex`. Under the default `utf8` the floor reads as described above.

The two services must derive the same key bytes from the string they share. auth.provider (0.18 and later) reads `keys.signing.secret` as `keys.signing.secret-encoding` names (`hex`, `base64` or `utf8`), and when that is unset reads hex if the value is whole bytes of hex, else base64. This verifier's default is `utf8`, so pairing it with such an issuer on the same string needs the same encoding on both sides: set `secretEncoding = "hex"` or `"base64"` here, or set `secret-encoding = utf8` on the provider. A mismatch is not a boot error on either side; every token is answered `401`.

### Rotating the HS256 secret

Under a single shared secret there is no way to change it without an outage: the moment auth.provider signs with a new value, every token already in flight fails here until both services have restarted in lockstep. `previousSecrets` is the overlap window that removes the lockstep — the same `kid` + `secret` + `expiresAt` shape auth.provider rotates with, so one pair of values moves on both sides.

1. Generate the new secret: `openssl rand -hex 32`.
2. **Verifier first.** Add the *new* secret as a previous secret while the old one is still current, and restart. The verifier now accepts both; nothing has changed about what the provider mints.

   ```hocon
   oauth.jwt {
     algorithm = "HS256"
     kid = "v0"                 # still the secret the provider signs with
     secret = ${OAUTH_JWT_SECRET}
     previousSecrets = [{
       kid = "v1"               # the incoming secret, accepted ahead of the cutover
       secret = ${OAUTH_JWT_NEXT_SECRET}
       expiresAt = "2026-09-01T00:00:00Z"
     }]
   }
   ```

3. **Then the provider.** Move it to the new `kid`/`secret`, keeping the old pair in *its* `previousSecrets`, and restart. Tokens now arrive signed with the new secret and the verifier already accepts them.
4. **Verifier again.** Swap the roles: the new secret becomes `kid`/`secret`, the old one moves into `previousSecrets` with an `expiresAt` of your access-token TTL plus a buffer (auth.provider ships one-hour tokens). Restart.
5. Once that timestamp passes, the retired secret stops verifying on its own — no restart needed. Delete the entry from both configs at your convenience.

Notes:

- The field carries auth.provider's name, but on the verifier it means **every secret accepted besides the current one**. That is why step 2 stages the *incoming* secret there before the provider has ever signed with it: the verifier has to span the cutover from both sides, and this is the list that lets it.
- `expiresAt` is evaluated per request, so a window closes without a restart. A retired secret inside its window can still **mint** tokens for anyone holding it, which is why the window should be a token lifetime, not a quarter.
- `kid` is optional and unset means what it always meant: one secret verifies everything and the token header is never read. Setting it — which `previousSecrets` requires — starts pinning the header, and a token carrying an unconfigured `kid` is refused.
- A token that carries **no** `kid` is still accepted: it is tried against every secret configured, current and previous. That costs one signature check per secret, which is why `previousSecrets` is capped at **3** entries.
- The list is HS256-only, and **an empty `previousSecrets = []` under RS256/ES256/ES384/EdDSA/ML-DSA is refused too** — the check is on the key being present, not on it having entries. Those algorithms rotate through the JWKS at `jwksUri`, which already carries every key the issuer publishes, so the block configures nothing and is rejected at boot rather than silently ignored, in a config file and in a config object handed to `createApp` alike. Do not leave it behind when switching a config to an asymmetric algorithm.
- `kid` is the exception: it is HS256-only in effect but *accepted and ignored* under the asymmetric algorithms, which match `kid` against the JWKS they fetch. It will not break an asymmetric boot.

## Observability

An authorization service that cannot answer "why was this request denied?" from its own output is undiagnosable during the incident it is at the centre of. Both surfaces below are on by default in `createApp`; the deployable template's [README](templates/standalone/README.md#observability) has the operator detail.

### The decision log

One structured event per decision, named `decision`, at `info`:

```json
{"msg":"decision","requestId":"6f1c…","sub":"user-42","resource":"project:7","action":"read","decision":"deny","code":"invalid_scope","deniedBy":{"ruleType":"scope","refused":["invalid_scope"]},"durationMs":0.412}
```

`satisfiedBy` replaces `deniedBy` on an allow, naming the rule that satisfied each granting group; a restricting group narrowed the allow and granted nothing, so it is left out, and an allow `rule.onEmptyRuleSet = "allow"` let through carries an empty list. A `POST /verify/batch` of N entries emits N lines sharing one `requestId`. `durationMs` is time in the pipelines and the evaluator, not the HTTP round trip.

When a rule reports the evaluation behind its answer (#244) — `packages/cedar` does — the line also carries `evaluations`, one entry per reporting rule in evaluation order: `{"ruleType":"cedar","code":"cedar_deny","passed":false,"evaluation":{"status":"completed","revision":"sha256:9f2c…","determiningPolicies":["30-forbid-contractors"]}}` — a completed Cedar answer names the policies that determined it (#199). `passed` is there because a group is an OR: a rule that forbade, followed by one that permitted, is an allow whose line lists both, and the first is the revision that *refused*. See [Recording which policy revision decided](#recording-which-policy-revision-decided). A deployment with no policy-backed rule writes the line it always wrote.

`logging.level` (`LOG_LEVEL`) is the switch — the line is `info`, so `warn` turns the stream off, and there is no second flag. A deny is a normal outcome for a decision point rather than a fault, so it is not routed to `warn`: that would let any caller manufacture warn-level noise. Alert on the metrics, read the log for the "why".

**Never logged:** the raw bearer token, the claim set beyond `sub`, and the caller's `context` object — free-form, forwarded verbatim to collectors, and therefore exactly where a calling service's own request payload ends up.

### Failure events

A decision that could not be made is logged at `error`, and the line says what kind of failure it was and where (#200):

```json
{"msg":"verify_internal_error","endpoint":"/verify","requestId":"6f1c…","category":"collector_threw","collector":"attribute.collectors[1] (EntitlementStoreCollector)","err":{"message":"entitlement store is down"}}
```

| Event | Answered | `category` | Also names |
|---|---|---|---|
| `collector_timeout` | `403 collector_timeout` | `collector_timeout` | `collector`: the entry that overran `verify.collectorTimeoutMs`, or the list itself (`attribute.collectors`) when the pipeline overran `verify.collectorDeadlineMs` |
| `rule_timeout` | `403 rule_timeout` | `rule_timeout` | `rule`: `{ ruleType, code }` |
| `attribute_conflict` | `403 attribute_conflict` | `attribute_conflict` | — (two collectors disagreed; neither alone is answerable) |
| `verify_internal_error` | `500 internal_error` | `collector_threw`, `rule_threw`, `body_rejected` or `internal` | `collector` for `collector_threw`, `rule` for `rule_threw` |

`category` is a closed set of those seven values, so filter by equality rather than by a regex over `err.message`. `collector` is the entry's position in `attribute.collectors` / `rule.collectors` plus its class, both fixed by configuration. `body_rejected` is a body-parser failure the deny envelope does not map to a 4xx (e.g. a request stream something in front of the router already read); `internal` is anything that did not come out of a decision's own collect or evaluation — a resource parser or authenticator that threw, whatever it threw. An unreachable JWKS is not among them: it is answered `503 verification_unavailable` before any decision and logged as `jwt_verification_unavailable`.

Nothing the router adds to these lines carries the credential, the claims or `context`. The category is an enum. The collector is the one the collector runner recorded for that decision — never a name read off the error, so a collector cannot relabel itself by throwing a `CollectorTimeoutError` it built — and a timeout nothing recorded is `collector: "unattributed"`. A rule's `ruleType` and `code` are carried only when identifier-shaped (a letter, then letters, digits, `_`, `.` or `-`, at most 64 characters), since a rule collector may build them per request, and are `redacted` otherwise. The request id is validated as below. `err` is the error as thrown, with one exception: the three deny errors core defines (`CollectorTimeoutError`, `RuleTimeoutError`, `AttributeConflictError`) name a collector, a rule or an attribute key in their message and their own fields, so each is logged rebuilt — the classified collector or rule, the key held to the same identifier shape, and a stack of the header line only. Any other error's message is its author's responsibility.

**Request correlation.** An `x-request-id` the caller sent is echoed as a response header on every answer the decision endpoints give — allow, deny, refusal and `500` — and carried as `requestId` on every line above and on the `decision` line, so a denial can be matched to the enforcing service's own log. It is carried only as 1–128 characters of `A-Z a-z 0-9 - _ . : + / = #` (UUIDs, ULIDs, hex and W3C trace ids, base64 and protobuf.interceptors' own ids all fit). Any other value is treated as absent — not echoed, not logged, not forwarded to collectors — and no id is minted when the caller sent none.

### Recording which policy revision decided

After a policy update or during a rolling deployment, a decision's result and rule codes do not say which policy *contents* produced it: a Cedar policy keeps its id while its text changes. A rule backed by a policy evaluator therefore reports, per answer, the evaluation behind it (#244):

```json
"evaluated": [{ "code": "cedar_deny", "message": "Denied by Cedar policy", "passed": false,
                "evaluation": { "status": "completed", "revision": "sha256:9f2c…" } }]
```

| `evaluation` | means |
| --- | --- |
| `{ "status": "completed", "revision": "sha256:…" }` | the evaluator ran to an answer — a permit, a forbid, or no policy applying — against that revision, and vouches for it |
| `{ "status": "failed", … }` | the evaluator was invoked and did not produce a clean answer: the call failed, Cedar raised evaluation errors, the engine answered from a policy set other than the one loaded, or it named no revision under `requireConfirmedRevision`. The rule failed closed; **no policy produced this denial** |
| `{ "status": "not_invoked" }` | the rule failed before asking its evaluator (the request could not be built). No revision key of either kind: nothing was evaluated |
| `"revision": null`, with `"loadedRevision": "sha256:…"` | the evaluator ran, and what it evaluated cannot be established — every answer of the out-of-process `http` engine, since cedar-agent does not say what it holds. `loadedRevision` is what this verifier loaded at boot: worth recording, **not proof of what ran** |
| absent | the rule reported nothing — a TypeScript rule has no policy source to name; the deployed version and its config are what decided. Also what an older verifier, or one that has not opted in, answers: **absence means unknown** |

**Which policies decided (#199).** A `completed` evaluation may also name the policies that determined the answer — for an allow, the permits that applied; for a deny, the forbids that did:

```json
"evaluation": { "status": "completed", "revision": "sha256:9f2c…",
                "determiningPolicies": ["30-forbid-contractors"] }
```

`determiningPolicies` is a set of policy ids as the rule's producer names them, and an empty list when no policy applied. It holds at most `DETERMINING_POLICIES_MAX` (32) ids, each 1–128 UTF-16 units of well-formed text with none of `POLICY_ID_FORBIDDEN_RANGES` — the controls, and the characters that break, reorder or hide in a line (`POLICY_ID_MAX_LENGTH`). Whatever the evaluator named beyond that — past the bound, or an id outside that shape — is counted in `determiningPoliciesOmitted`, present only when it is not zero. Beside `"revision": null` the ids are as unconfirmed as the revision: they name policies in whatever set the evaluator held. A `failed` or `not_invoked` evaluation carries neither key, because no policy decided that answer; neither does a rule that does not know — **absence means the rule did not say**. A rule names them through its reporter (`report.boundDeterminingPolicies`), which applies the bounds of the core that checks them and is absent on a core that predates them — so a package that reports them can be upgraded ahead of the server: under an older one it reports the rest without them, rather than fail. The deny `code` is unchanged: the ids sit beside it, not instead of it.

The Cedar rule group reports them, named for the policy files (`30-forbid-contractors`, or `20-rules#2` for the second policy of a file holding several) — see [`packages/cedar`](packages/cedar/README.md#policy-revision-which-policies-decided).

The reference sits on the outcome of the rule that reported it, so a decision made under two policy sources carries two revisions, never one standing for both. In a batch every entry carries its own; a batch does not pin a snapshot, and needs none while the policy set is loaded once at boot — each replica reports the snapshot *it* evaluated, which during a rolling deployment is how two answers to the same request are told apart. A deny made without a policy evaluation — the router's `collector_timeout`, `rule_timeout` and `attribute_conflict`, and the evaluator's `no_applicable_rule` — has no groups and so no evaluation, and a request refused before evaluation (`400`, `401`, `503`) is not a decision at all: neither is ever recorded as decided by a policy.

**Where it goes.** The `decision` event always carries it, as `evaluations` — the determining policies included. The response carries it only under `verify.evaluationInResponse = "include"` (default `"omit"`, under which the response is key-for-key what it was). The opt-in is the deployment's rather than the caller's — unlike XACML's `ReturnPolicyIdList` or OPA's `?provenance=true` — because it tells any holder of an accepted token when the policy set changed, whether a denial was a policy's or the engine failing, and which policies determined each answer. Pair it with [`http.callerAuth`](#configuration) where that matters.

**What an application stores.** For each operation it authorizes or refuses: the `decision`, the deny `code`, the `reason` (which carries each `evaluation`), and the `x-request-id` it sent. The PDP's `decision` event carries the same `requestId` and the same `evaluations`, so the two records join on the id — and, for a batch, on the id plus the entry's `resource` and `action`. A client that *requires* a revision treats an allow whose satisfying outcomes carry no string `revision` as not established, and decides for itself what to do with it; on the PDP side, `requireConfirmedRevision = true` on the Cedar collector turns such an answer into a deny before it leaves (and refuses at boot an engine that could never satisfy it).

**What a revision does not promise.** It identifies policy contents — for `packages/cedar`, the `*.cedar` files by name and text ([the algorithm](packages/cedar/README.md#policy-revision-which-policies-decided)). The attribute mapping, `onNoDeterminingPolicy`, the evaluator's version and the attributes the request was decided over shape an answer too, and none of them is in it. Replaying a decision needs those as well; the revision tells you which policies to replay against, not that the replay will agree.

### Metrics

`GET /metrics`, Prometheus text exposition format:

| Metric | Type | Labels |
|---|---|---|
| `auth_decisions_total` | counter | `decision` |
| `auth_denials_total` | counter | `code` |
| `auth_decision_duration_seconds` | histogram | `decision` |
| `auth_collector_failures_total` | counter | `collector`, `category` |
| `http_request_duration_seconds` | histogram | `method`, `route`, `status` |
| `auth_policy_verifier_*` | various | Node process defaults |

`http_request_duration_seconds` matches [auth.provider](https://github.com/o3co/auth.provider)'s name and label set, so one Prometheus job covers both halves of the stack.

**Every label is bounded**, because an unbounded one mints a fresh time series per distinct value — which is how a metrics endpoint takes down the monitoring meant to watch it. `resource`, `action` and `sub` are not labels at all: they come from the request (body or token) and belong on the log line, where high cardinality is the point. `route` is the Express route pattern with unmatched requests collapsing to `route="unmatched"`; `method` is an allowlist with everything else `"other"`; `code` is capped at 32 distinct values. On `auth_collector_failures_total`, `collector` is a configured entry (capped at 32 the same way) and `category` is `collector_timeout` or `collector_threw`.

**`/metrics` is not gated by `http.callerAuth`.** Prometheus scrape configs carry `authorization` / `basic_auth` / `oauth2` and no arbitrary header, so gating it on `x-caller-token` would make it unscrapable by a stock scraper and push operators into handing the credential that authorizes *decisions* to the monitoring system. The endpoint publishes counts and latencies with bounded labels and nothing about any individual decision. The boundary is the bind address, which is loopback by default (#108) — put the scraper on the host (a sidecar in the same Kubernetes pod shares the network namespace and reaches `127.0.0.1:3000/metrics` with the default untouched), and where the bind must be `0.0.0.0`, restrict the port at the network layer as you already do for `/verify`.

## Development

```bash
pnpm install
pnpm -r build    # build all packages
pnpm -r test     # test all packages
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

`make build` builds the `runtime` stage with `--pull --no-cache-filter=runtime`,
so each build takes the Node line's newest patch and Alpine's current packages.
The runtime image holds no package manager but apk: it drops the npm, npx,
corepack and pnpm the build used, so `docker exec … npm` does not work there.
The scaffolder generates `pnpm-lock.yaml`; the image builds with
`--frozen-lockfile` and will not build without it.

`HTTP_HOSTNAME=0.0.0.0` is required for the port to be reachable at all — the
config binds loopback by default, and the container's `HEALTHCHECK` reports
`unhealthy` when it is not set rather than pretending otherwise. Publishing the
port is also what makes `HTTP_CALLER_AUTH_TOKEN` necessary: `/verify` answers
with an authorization decision, so a reachable port with no credential answers
anyone who can route to it. See
[`templates/standalone/README.md`](templates/standalone/README.md#docker).

## Related Projects

- [auth.provider](https://github.com/o3co/auth.provider) — OAuth 2.0 / OIDC provider: authentication and token issuance
- [auth.proxy](https://github.com/o3co/auth.proxy) — Token validation reverse proxy
- [protobuf.interceptors](https://github.com/o3co/protobuf.interceptors) — protobuf method option authorization interceptors for gRPC / ConnectRPC (calls this service for authorization decisions)
- [auth](https://github.com/o3co/auth) — Architecture docs and E2E tests

## Coverage

Per-package coverage is tracked on Codecov and broken down by flag:

- [core](https://codecov.io/gh/o3co/auth.policy-verifier?flag=core) — engine core
- [builtins](https://codecov.io/gh/o3co/auth.policy-verifier?flag=builtins) — built-in collectors and rules
- [server](https://codecov.io/gh/o3co/auth.policy-verifier?flag=server) — HTTP server layer

Run locally with `pnpm run test:coverage` to generate reports under each package's `coverage/`.

## License

Apache License 2.0 — Copyright 2026 1o1 Co. Ltd.
