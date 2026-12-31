// SPDX-FileCopyrightText: 2026 1o1 Co. Ltd.
// SPDX-License-Identifier: Apache-2.0

import {
	DEFAULT_EVALUATE_DEADLINE_MS,
	DEFAULT_RULE_TIMEOUT_MS,
	MAX_TIMER_MS,
} from "@o3co/auth.policy-verifier.core";
import { describe, expect, it } from "vitest";
import {
	AppConfigSchema,
	JWT_MODE_MIGRATION_MESSAGE,
	JWT_MODE_REMOVED_KEYS,
} from "#/config/application.schema.mjs";
import {
	DEFAULT_BATCH_CONCURRENCY,
	DEFAULT_COLLECT_DEADLINE_MS,
	DEFAULT_COLLECTOR_CONCURRENCY,
	DEFAULT_COLLECTOR_TIMEOUT_MS,
	DEFAULT_MAX_ACTION_LENGTH,
	DEFAULT_MAX_BATCH_SIZE,
	DEFAULT_MAX_BODY_BYTES,
	DEFAULT_MAX_CONTEXT_ENTRIES,
	DEFAULT_MAX_CONTEXT_VALUE_LENGTH,
	DEFAULT_MAX_RESOURCE_LENGTH,
	MAX_PREVIOUS_SECRETS,
	MIN_SECRET_ENTROPY_BYTES,
} from "#/config/defaults.mjs";
import { checkHs256Rotation, parseHs256Rotation } from "#/config/hs256Rotation.mjs";
import { type JwksFetchConfig, resolveJwksFetchBounds } from "#/config/jwks.mjs";
import { type JwtTimeClaimConfig, resolveJwtTimeClaimBounds } from "#/jwt/tokenAuthenticator.mjs";

const baseBody = {
	attribute: { collectors: [] },
	rule: { collectors: [] },
};

/**
 * 64 hex characters — 32 decoded bytes, the entropy floor enforced on every
 * HS256 secret. Every HS256 fixture in this file has to clear it, so the
 * cases about other keys are not silently testing a rejected secret instead.
 */
const SECRET = "11".repeat(32);
const OLD_SECRET = "22".repeat(32);

/** Issuer/audience are required whenever validation is on; most cases here only care about keys. */
const rfc9068 = { issuer: "https://issuer.test", audience: "https://api.test" };

describe("AppConfigSchema — JWT algorithm validation", () => {
	it("rejects HS256 without secret", () => {
		const result = AppConfigSchema.safeParse({
			oauth: { jwt: { algorithm: "HS256", mode: "verify", ...rfc9068 } },
			...baseBody,
		});
		expect(result.success).toBe(false);
		if (!result.success) {
			expect(result.error.issues.some((i) => i.message === "secret is required for HS256")).toBe(
				true,
			);
		}
	});

	it.each(["RS256", "ES256", "ES384", "EdDSA", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87"])(
		"rejects %s without any key source",
		(algorithm) => {
			const result = AppConfigSchema.safeParse({
				oauth: { jwt: { algorithm, mode: "verify", ...rfc9068 } },
				...baseBody,
			});
			expect(result.success).toBe(false);
			if (!result.success) {
				expect(
					result.error.issues.some((i) =>
						i.message.includes(`jwksUri or publicKey/publicKeyPath is required for ${algorithm}`),
					),
				).toBe(true);
			}
		},
	);

	it("accepts unknown algorithm names (validated at registry lookup, not at schema)", () => {
		// User-registered algorithms are responsible for their own config validation
		// inside their KeyResolverFactory. The schema intentionally accepts any string.
		const result = AppConfigSchema.safeParse({
			oauth: { jwt: { algorithm: "ES512", mode: "verify", custom: "value", ...rfc9068 } },
			...baseBody,
		});
		expect(result.success).toBe(true);
	});

	it("accepts HS256 with secret", () => {
		const result = AppConfigSchema.safeParse({
			oauth: { jwt: { algorithm: "HS256", secret: SECRET, mode: "verify", ...rfc9068 } },
			...baseBody,
		});
		expect(result.success).toBe(true);
	});

	it("skips key-material validation in insecure-decode mode", () => {
		const result = AppConfigSchema.safeParse({
			oauth: { jwt: { algorithm: "RS256", mode: "insecure-decode" } },
			...baseBody,
		});
		expect(result.success).toBe(true);
	});
});

describe("AppConfigSchema — HS256 secret entropy floor", () => {
	const FUTURE = "2999-01-01T00:00:00Z";

	/** Parses an `oauth.jwt` HS256 block with the RFC 9068 fields in place. */
	const parseJwt = (jwt: Record<string, unknown>) =>
		AppConfigSchema.safeParse({
			oauth: { jwt: { algorithm: "HS256", mode: "verify", ...rfc9068, ...jwt } },
			...baseBody,
		});

	it.each([
		["a one-character secret", "x"],
		["a placeholder value", "your-secret"],
		["a 32-character hex secret — 16 decoded bytes", "ab".repeat(16)],
		["32 alphanumerics — a base64 body carrying 24 bytes", "a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6"],
	])("refuses %s at config-parse time", (_label, secret) => {
		const result = parseJwt({ secret });
		expect(result.success).toBe(false);
		if (!result.success) {
			const issue = result.error.issues.find((i) => i.path.at(-1) === "secret");
			expect(issue?.message).toMatch(/at least 32 bytes/);
			expect(issue?.message).toMatch(/openssl rand -hex 32/);
		}
	});

	it("never echoes the rejected secret into the failure", () => {
		const result = parseJwt({ secret: "hunter2-do-not-leak" });
		expect(result.success).toBe(false);
		if (!result.success) {
			expect(JSON.stringify(result.error.issues)).not.toContain("hunter2-do-not-leak");
		}
	});

	it.each([
		["a 64-character hex secret", SECRET],
		["a padded base64 secret", "qmV+afsq/SMZ7hPGs9edVQDvPzNmjXemJNjqti181v0="],
		["a passphrase at exactly the floor", `${"a".repeat(MIN_SECRET_ENTROPY_BYTES - 1)}!`],
	])("accepts %s", (_label, secret) => {
		expect(parseJwt({ secret }).success).toBe(true);
	});

	it("holds a previousSecrets entry to the same floor", () => {
		const result = parseJwt({
			secret: SECRET,
			kid: "v1",
			previousSecrets: [{ kid: "v0", secret: "x", expiresAt: FUTURE }],
		});
		expect(result.success).toBe(false);
		if (!result.success) {
			const issue = result.error.issues.find((i) => i.message.includes("previousSecrets[0]"));
			expect(issue?.path).toEqual(["oauth", "jwt", "previousSecrets", 0, "secret"]);
			expect(issue?.message).toMatch(/at least 32 bytes/);
		}
	});

	it("does not apply the floor in insecure-decode mode — no key material is used", () => {
		const result = AppConfigSchema.safeParse({
			oauth: { jwt: { algorithm: "HS256", mode: "insecure-decode", secret: "x" } },
			...baseBody,
		});
		expect(result.success).toBe(true);
	});
});

describe("AppConfigSchema — JWKS transport security", () => {
	const httpsUri = "https://auth-provider.test/.well-known/jwks.json";
	const rs256 = { algorithm: "RS256", mode: "verify", jwksUri: httpsUri, ...rfc9068 };

	/** Parses an RS256 verify config whose JWKS keys the case under test overrides. */
	const parseWithJwks = (jwt: Record<string, unknown>) =>
		AppConfigSchema.safeParse({ oauth: { jwt: { ...rs256, ...jwt } }, ...baseBody });

	it("accepts an https jwksUri", () => {
		expect(parseWithJwks({}).success).toBe(true);
	});

	it("rejects a plaintext jwksUri at config-parse time, not at first request", () => {
		const result = parseWithJwks({ jwksUri: "http://auth-provider:3000/.well-known/jwks.json" });
		expect(result.success).toBe(false);
		if (!result.success) {
			const issue = result.error.issues.find((i) => i.path.at(-1) === "jwksUri");
			expect(issue?.message).toContain("https");
		}
	});

	it.each([
		"http://localhost:3000/.well-known/jwks.json",
		"http://127.0.0.1:3000/.well-known/jwks.json",
		"http://[::1]:3000/.well-known/jwks.json",
	])("accepts plaintext %s — the loopback carve-out", (jwksUri) => {
		expect(parseWithJwks({ jwksUri }).success).toBe(true);
	});

	it("rejects a jwksUri that is not an absolute URL", () => {
		expect(parseWithJwks({ jwksUri: "auth-provider/.well-known/jwks.json" }).success).toBe(false);
	});

	it("leaves the jwksUri unchecked in insecure-decode mode — no key is ever fetched", () => {
		const result = AppConfigSchema.safeParse({
			oauth: {
				jwt: {
					algorithm: "RS256",
					mode: "insecure-decode",
					jwksUri: "http://auth-provider:3000/.well-known/jwks.json",
				},
			},
			...baseBody,
		});
		expect(result.success).toBe(true);
	});

	it("defaults the JWKS fetch bounds", () => {
		const result = AppConfigSchema.parse({ oauth: { jwt: rs256 }, ...baseBody });
		expect(result.oauth.jwt?.jwksTimeoutMs).toBe(5000);
		expect(result.oauth.jwt?.jwksCooldownMs).toBe(30_000);
		expect(result.oauth.jwt?.jwksCacheMaxAgeMs).toBe(600_000);
	});

	it("coerces the strings a HOCON env substitution produces", () => {
		const result = AppConfigSchema.parse({
			oauth: {
				jwt: {
					...rs256,
					jwksTimeoutMs: "2000",
					jwksCooldownMs: "10000",
					jwksCacheMaxAgeMs: "120000",
				},
			},
			...baseBody,
		});
		expect(result.oauth.jwt?.jwksTimeoutMs).toBe(2000);
		expect(result.oauth.jwt?.jwksCooldownMs).toBe(10_000);
		expect(result.oauth.jwt?.jwksCacheMaxAgeMs).toBe(120_000);
	});

	it.each(["jwksTimeoutMs", "jwksCacheMaxAgeMs"])("rejects a non-positive %s", (key) => {
		for (const value of [0, -1, 1.5]) {
			const result = parseWithJwks({ [key]: value });
			expect(result.success).toBe(false);
			if (!result.success) {
				expect(result.error.issues.some((i) => i.path.at(-1) === key)).toBe(true);
			}
		}
	});

	it("rejects a negative cooldown", () => {
		expect(parseWithJwks({ jwksCooldownMs: -1 }).success).toBe(false);
	});

	it("accepts a zero cooldown — refetching on every miss is a deliberate choice", () => {
		expect(parseWithJwks({ jwksCooldownMs: 0 }).success).toBe(true);
	});
});

describe("AppConfigSchema — empty rule set policy", () => {
	it("defaults rule.onEmptyRuleSet to deny", () => {
		const result = AppConfigSchema.parse({
			oauth: { jwt: { algorithm: "HS256", secret: SECRET, mode: "verify", ...rfc9068 } },
			...baseBody,
		});
		expect(result.rule.onEmptyRuleSet).toBe("deny");
	});

	it("accepts an explicit allow opt-out", () => {
		const result = AppConfigSchema.parse({
			oauth: { jwt: { algorithm: "HS256", secret: SECRET, mode: "verify", ...rfc9068 } },
			attribute: { collectors: [] },
			rule: { collectors: [], onEmptyRuleSet: "allow" },
		});
		expect(result.rule.onEmptyRuleSet).toBe("allow");
	});

	it("rejects an unrecognized onEmptyRuleSet value", () => {
		const result = AppConfigSchema.safeParse({
			oauth: { jwt: { algorithm: "HS256", secret: SECRET, mode: "verify", ...rfc9068 } },
			attribute: { collectors: [] },
			rule: { collectors: [], onEmptyRuleSet: "maybe" },
		});
		expect(result.success).toBe(false);
	});
});

describe("AppConfigSchema — RFC 9068 token validation", () => {
	const hs256 = { algorithm: "HS256", secret: SECRET };

	it('rejects mode="verify" without an issuer', () => {
		const result = AppConfigSchema.safeParse({
			oauth: { jwt: { ...hs256, mode: "verify", audience: "https://api.test" } },
			...baseBody,
		});
		expect(result.success).toBe(false);
		if (!result.success) {
			expect(result.error.issues.some((i) => i.message.includes("issuer"))).toBe(true);
		}
	});

	it('rejects mode="verify" without an audience', () => {
		const result = AppConfigSchema.safeParse({
			oauth: { jwt: { ...hs256, mode: "verify", issuer: "https://issuer.test" } },
			...baseBody,
		});
		expect(result.success).toBe(false);
		if (!result.success) {
			expect(result.error.issues.some((i) => i.message.includes("audience"))).toBe(true);
		}
	});

	it("rejects an empty issuer string", () => {
		const result = AppConfigSchema.safeParse({
			oauth: { jwt: { ...hs256, mode: "verify", issuer: "", audience: "https://api.test" } },
			...baseBody,
		});
		expect(result.success).toBe(false);
	});

	it("accepts an audience list", () => {
		const result = AppConfigSchema.safeParse({
			oauth: {
				jwt: {
					...hs256,
					mode: "verify",
					issuer: "https://issuer.test",
					audience: ["https://api.test", "https://api2.test"],
				},
			},
			...baseBody,
		});
		expect(result.success).toBe(true);
	});

	it("defaults tokenType to at+jwt", () => {
		const result = AppConfigSchema.parse({
			oauth: { jwt: { ...hs256, mode: "verify", ...rfc9068 } },
			...baseBody,
		});
		expect(result.oauth.jwt?.tokenType).toBe("at+jwt");
	});

	it("does not require issuer/audience in insecure-decode mode", () => {
		const result = AppConfigSchema.safeParse({
			oauth: { jwt: { algorithm: "HS256", mode: "insecure-decode" } },
			...baseBody,
		});
		expect(result.success).toBe(true);
	});
});

describe("AppConfigSchema — batch decisions", () => {
	const validJwt = { algorithm: "HS256", secret: SECRET, mode: "verify", ...rfc9068 };

	it("defaults verify.maxBatchSize to 50", () => {
		const result = AppConfigSchema.parse({ oauth: { jwt: validJwt }, ...baseBody });
		expect(result.verify.maxBatchSize).toBe(50);
	});

	it("accepts an operator-set cap", () => {
		const result = AppConfigSchema.parse({
			oauth: { jwt: validJwt },
			...baseBody,
			verify: { maxBatchSize: 200 },
		});
		expect(result.verify.maxBatchSize).toBe(200);
	});

	it("coerces the string a HOCON env substitution produces", () => {
		const result = AppConfigSchema.parse({
			oauth: { jwt: validJwt },
			...baseBody,
			verify: { maxBatchSize: "25" },
		});
		expect(result.verify.maxBatchSize).toBe(25);
	});

	it.each([0, -1, 1.5])("rejects %s as a cap", (value) => {
		const result = AppConfigSchema.safeParse({
			oauth: { jwt: validJwt },
			...baseBody,
			verify: { maxBatchSize: value },
		});
		expect(result.success).toBe(false);
	});
});

describe("AppConfigSchema — collector bounds", () => {
	const validJwt = { algorithm: "HS256", secret: SECRET, mode: "verify", ...rfc9068 };

	const parseVerify = (verify: Record<string, unknown>) =>
		AppConfigSchema.safeParse({ oauth: { jwt: validJwt }, ...baseBody, verify });

	it("defaults to the bounds core ships", () => {
		const result = AppConfigSchema.parse({ oauth: { jwt: validJwt }, ...baseBody });
		expect(result.verify.collectorTimeoutMs).toBe(DEFAULT_COLLECTOR_TIMEOUT_MS);
		expect(result.verify.collectorDeadlineMs).toBe(DEFAULT_COLLECT_DEADLINE_MS);
		expect(result.verify.collectorConcurrency).toBe(DEFAULT_COLLECTOR_CONCURRENCY);
	});

	it("takes operator-set bounds", () => {
		const result = parseVerify({
			collectorTimeoutMs: 500,
			collectorDeadlineMs: 1_500,
			collectorConcurrency: 4,
		});
		expect(result.success).toBe(true);
		if (result.success) {
			expect(result.data.verify.collectorTimeoutMs).toBe(500);
			expect(result.data.verify.collectorDeadlineMs).toBe(1_500);
			expect(result.data.verify.collectorConcurrency).toBe(4);
		}
	});

	it("coerces the strings a HOCON env substitution produces", () => {
		const result = parseVerify({
			collectorTimeoutMs: "500",
			collectorDeadlineMs: "1500",
			collectorConcurrency: "4",
		});
		expect(result.success).toBe(true);
		if (result.success) {
			expect(result.data.verify.collectorTimeoutMs).toBe(500);
			expect(result.data.verify.collectorDeadlineMs).toBe(1_500);
			expect(result.data.verify.collectorConcurrency).toBe(4);
		}
	});

	it.each([
		["a zero timeout — every collector dead on arrival", { collectorTimeoutMs: 0 }],
		["a negative timeout", { collectorTimeoutMs: -1 }],
		["a fractional timeout", { collectorTimeoutMs: 1.5 }],
		["a non-numeric timeout", { collectorTimeoutMs: "abc" }],
		["an empty timeout — `VAR=` substituted", { collectorTimeoutMs: "" }],
		["`false`, which `Number` reads as 0", { collectorTimeoutMs: false }],
		["a null deadline", { collectorDeadlineMs: null }],
		["a zero deadline", { collectorDeadlineMs: 0 }],
		["a zero concurrency — a fan-out that runs nothing", { collectorConcurrency: 0 }],
		["a fractional concurrency", { collectorConcurrency: 1.5 }],
	])("rejects %s", (_label, verify) => {
		expect(parseVerify(verify).success).toBe(false);
	});
});

describe("AppConfigSchema — token lifetime bounds", () => {
	const validJwt = { algorithm: "HS256", secret: SECRET, mode: "verify", ...rfc9068 };

	/** Parses a valid verify config whose lifetime bounds the case under test overrides. */
	const parseWithBounds = (jwt: Record<string, unknown>) =>
		AppConfigSchema.safeParse({ oauth: { jwt: { ...validJwt, ...jwt } }, ...baseBody });

	it("defaults maxTokenAgeSeconds to a day and clockToleranceSeconds to zero", () => {
		const result = AppConfigSchema.parse({ oauth: { jwt: validJwt }, ...baseBody });
		expect(result.oauth.jwt?.maxTokenAgeSeconds).toBe(86_400);
		expect(result.oauth.jwt?.clockToleranceSeconds).toBe(0);
	});

	// The defaults must reach insecure-decode deployments too: the decode path
	// restates these checks by hand, and a mode that skipped them would accept
	// the eternal token the verifying mode refuses.
	it("defaults both bounds in insecure-decode mode as well", () => {
		const result = AppConfigSchema.parse({
			oauth: { jwt: { mode: "insecure-decode" } },
			...baseBody,
		});
		expect(result.oauth.jwt?.maxTokenAgeSeconds).toBe(86_400);
		expect(result.oauth.jwt?.clockToleranceSeconds).toBe(0);
	});

	it("coerces the strings a HOCON env substitution produces", () => {
		const result = AppConfigSchema.parse({
			oauth: { jwt: { ...validJwt, maxTokenAgeSeconds: "600", clockToleranceSeconds: "60" } },
			...baseBody,
		});
		expect(result.oauth.jwt?.maxTokenAgeSeconds).toBe(600);
		expect(result.oauth.jwt?.clockToleranceSeconds).toBe(60);
	});

	it.each([0, -1, 1.5])("rejects %s as a maxTokenAgeSeconds", (value) => {
		const result = parseWithBounds({ maxTokenAgeSeconds: value });
		expect(result.success).toBe(false);
		if (!result.success) {
			expect(result.error.issues.some((i) => i.path.at(-1) === "maxTokenAgeSeconds")).toBe(true);
		}
	});

	it("accepts a zero clock tolerance — no skew allowance is the default and a valid choice", () => {
		expect(parseWithBounds({ clockToleranceSeconds: 0 }).success).toBe(true);
	});

	// Bounded above on purpose: tolerance extends the life of every token the
	// deployment accepts, so an unbounded knob is a way to spell "never expires".
	it.each([-1, 301, 86_400, 1.5])("rejects %s as a clockToleranceSeconds", (value) => {
		const result = parseWithBounds({ clockToleranceSeconds: value });
		expect(result.success).toBe(false);
		if (!result.success) {
			expect(result.error.issues.some((i) => i.path.at(-1) === "clockToleranceSeconds")).toBe(true);
		}
	});

	it("accepts the clock-tolerance ceiling itself", () => {
		expect(parseWithBounds({ clockToleranceSeconds: 300 }).success).toBe(true);
	});
});

describe("AppConfigSchema — one numeric reader at both boundaries", () => {
	// As with `checkJwksUri` and `checkHs256Rotation`, the invariant is stated
	// once and spent twice: the schema reads each numeric knob through
	// `resolveBound`, the runtime guard's reader, so a hand-built config cannot
	// get a different answer from a parsed one. Every case here asserts the two
	// boundaries character for character, because a message that drifts is a
	// check that has drifted.
	const validJwt = { algorithm: "HS256", secret: SECRET, mode: "verify", ...rfc9068 };

	/** Parses a valid verify config whose `oauth.jwt` knobs the case under test overrides. */
	const parseJwt = (jwt: Record<string, unknown>) =>
		AppConfigSchema.safeParse({ oauth: { jwt: { ...validJwt, ...jwt } }, ...baseBody });

	/** The schema's message for one key, or `undefined` when it accepted the value. */
	function schemaRefusal(config: Record<string, unknown>, key: string): string | undefined {
		const result = parseJwt(config);
		if (result.success) {
			return undefined;
		}
		return result.error.issues.find((issue) => issue.path.at(-1) === key)?.message;
	}

	/** The runtime guard's message for the same value, or `undefined` when it accepted it. */
	function guardRefusal(resolve: () => unknown): string | undefined {
		try {
			resolve();
			return undefined;
		} catch (cause) {
			return (cause as Error).message;
		}
	}

	/**
	 * Every `oauth.jwt` numeric knob, paired with the resolver that reads it for a
	 * config `createApp` was handed rather than one it parsed. The casts are the
	 * point: a hand-built config's static types cannot be trusted, which is why
	 * the guard exists at all.
	 */
	const jwtKnobs = [
		{
			key: "jwksTimeoutMs",
			resolve: (value: unknown) =>
				resolveJwksFetchBounds({ jwksTimeoutMs: value } as JwksFetchConfig, "oauth.jwt"),
		},
		{
			key: "jwksCooldownMs",
			resolve: (value: unknown) =>
				resolveJwksFetchBounds({ jwksCooldownMs: value } as JwksFetchConfig, "oauth.jwt"),
		},
		{
			key: "jwksCacheMaxAgeMs",
			resolve: (value: unknown) =>
				resolveJwksFetchBounds({ jwksCacheMaxAgeMs: value } as JwksFetchConfig, "oauth.jwt"),
		},
		{
			key: "maxTokenAgeSeconds",
			resolve: (value: unknown) =>
				resolveJwtTimeClaimBounds({ maxTokenAgeSeconds: value } as JwtTimeClaimConfig, "oauth.jwt"),
		},
		{
			key: "clockToleranceSeconds",
			resolve: (value: unknown) =>
				resolveJwtTimeClaimBounds(
					{ clockToleranceSeconds: value } as JwtTimeClaimConfig,
					"oauth.jwt",
				),
		},
	] as const;

	/**
	 * Values no numeric knob may take, whatever its floor. `false` and `""` are
	 * here rather than in a per-knob list on purpose: `Number(false)` and
	 * `Number("")` are both 0, which the knobs whose floor is 0 would otherwise
	 * accept as a deliberate zero.
	 */
	const refusedEverywhere: [string, unknown][] = [
		["true", true],
		["false", false],
		["null", null],
		["an empty string", ""],
		["a non-numeric string", "abc"],
		["a fractional value", 1.5],
		["an array", []],
		["an object", {}],
	];

	for (const knob of jwtKnobs) {
		describe(knob.key, () => {
			it.each(refusedEverywhere)(
				"refuses %s at both boundaries, in one wording",
				(_label, value) => {
					const fromGuard = guardRefusal(() => knob.resolve(value));
					expect(fromGuard).toBeDefined();
					expect(schemaRefusal({ [knob.key]: value }, knob.key)).toBe(fromGuard);
				},
			);
		});
	}

	// `false` must not read as a zero cooldown, nor `true` as a one-millisecond
	// timeout: the runtime guard refuses to boot on either.
	it("refuses jwksCooldownMs = false rather than read it as a zero cooldown", () => {
		expect(schemaRefusal({ jwksCooldownMs: false }, "jwksCooldownMs")).toBe(
			"oauth.jwt.jwksCooldownMs must be a non-negative integer number of milliseconds, got false",
		);
	});

	it("refuses jwksTimeoutMs = true rather than read it as a 1 ms timeout", () => {
		expect(schemaRefusal({ jwksTimeoutMs: true }, "jwksTimeoutMs")).toBe(
			"oauth.jwt.jwksTimeoutMs must be an integer between 1 and 2147483647 milliseconds, got true",
		);
	});

	it("still takes the strings a HOCON env substitution delivers, for every knob", () => {
		// The whole point of routing through `resolveBound` is that it coerces the
		// string form itself. A knob that stopped accepting "2000" would break
		// every deployment configured through the environment.
		const result = parseJwt({
			jwksTimeoutMs: "2000",
			jwksCooldownMs: "0",
			jwksCacheMaxAgeMs: "120000",
			maxTokenAgeSeconds: "600",
			clockToleranceSeconds: "60",
		});
		expect(result.success).toBe(true);
		if (result.success) {
			expect(result.data.oauth.jwt).toMatchObject({
				jwksTimeoutMs: 2000,
				jwksCooldownMs: 0,
				jwksCacheMaxAgeMs: 120_000,
				maxTokenAgeSeconds: 600,
				clockToleranceSeconds: 60,
			});
		}
	});

	it("reports two bad knobs in one block, not just the first", () => {
		// The reason the wrapper's issue is non-fatal. A fatal one would abort the
		// block at the first refusal and make a two-mistake config a two-round-trip
		// fix, which is the property `checkHs256Rotation` is built around.
		const result = parseJwt({ jwksTimeoutMs: false, clockToleranceSeconds: 999 });
		expect(result.success).toBe(false);
		if (!result.success) {
			expect(result.error.issues.map((issue) => issue.path.at(-1)).sort()).toEqual([
				"clockToleranceSeconds",
				"jwksTimeoutMs",
			]);
		}
	});

	it("leaves a sibling block's superRefine running when a knob elsewhere is refused", () => {
		// zod skips a block's `superRefine` once a field *in that block* failed, so
		// a refused `oauth.jwt` knob hides the RFC 9068 checks beside it. A refused
		// `http.port` does not: different block, so the jwt checks still report.
		const result = AppConfigSchema.safeParse({
			oauth: { jwt: { algorithm: "HS256", mode: "verify", audience: "https://api.test" } },
			...baseBody,
			http: { port: false },
		});
		expect(result.success).toBe(false);
		if (!result.success) {
			const messages = result.error.issues.map((issue) => issue.message);
			expect(messages).toContain("http.port must be an integer between 1 and 65535, got false");
			expect(messages).toContain('issuer is required when mode is "verify" (RFC 9068 §4)');
			expect(messages).toContain("secret is required for HS256");
		}
	});

	it("keeps the defaults reachable through the same reader", () => {
		const result = parseJwt({});
		expect(result.success).toBe(true);
		if (result.success) {
			expect(result.data.oauth.jwt).toMatchObject({
				jwksTimeoutMs: 5_000,
				jwksCooldownMs: 30_000,
				jwksCacheMaxAgeMs: 600_000,
				maxTokenAgeSeconds: 86_400,
				clockToleranceSeconds: 0,
			});
		}
	});
});

describe("AppConfigSchema — http.port", () => {
	// `http.port` goes through the same numeric reader: an integer from 1 to
	// 65535.
	const validJwt = { algorithm: "HS256", secret: SECRET, mode: "verify", ...rfc9068 };

	const parsePort = (port: unknown) =>
		AppConfigSchema.safeParse({ oauth: { jwt: validJwt }, ...baseBody, http: { port } });

	it("defaults to 3000 when the http section is absent", () => {
		const result = AppConfigSchema.parse({ oauth: { jwt: validJwt }, ...baseBody });
		expect(result.http.port).toBe(3000);
	});

	it("defaults to 3000 when the http section omits it", () => {
		const result = AppConfigSchema.parse({
			oauth: { jwt: validJwt },
			...baseBody,
			http: { hostname: "0.0.0.0" },
		});
		expect(result.http.port).toBe(3000);
	});

	it("takes the string HTTP_PORT delivers", () => {
		const result = parsePort("8080");
		expect(result.success).toBe(true);
		if (result.success) {
			expect(result.data.http.port).toBe(8080);
		}
	});

	it.each([
		// 0 is a real hazard, not a formality: listen(0) binds an arbitrary free
		// port, so the enforcement layer's configured address stops resolving to
		// this process — and 0 is what `Number(false)` and `Number(null)` produce.
		["zero", 0],
		["a negative port", -1],
		["a port above the 16-bit range", 65_536],
		["a fractional port", 3.5],
		["a non-numeric string", "abc"],
		["an empty string", ""],
		["true", true],
		["false", false],
		["null", null],
	])("refuses %s", (_label, port) => {
		const result = parsePort(port);
		expect(result.success).toBe(false);
		if (!result.success) {
			expect(result.error.issues.some((issue) => issue.path.join(".") === "http.port")).toBe(true);
		}
	});

	it("accepts the last usable port", () => {
		expect(parsePort(65_535).success).toBe(true);
	});

	it("names the key the operator wrote, in the shape every other knob uses", () => {
		const result = parsePort("abc");
		expect(result.success).toBe(false);
		if (!result.success) {
			expect(result.error.issues.find((issue) => issue.path.at(-1) === "port")?.message).toBe(
				'http.port must be an integer between 1 and 65535, got "abc"',
			);
		}
	});
});

describe("AppConfigSchema — multiple acceptable issuers", () => {
	const hs256 = { algorithm: "HS256", secret: SECRET };

	it("accepts an issuer list, matching the router's issuer type", () => {
		const result = AppConfigSchema.safeParse({
			oauth: {
				jwt: {
					...hs256,
					mode: "verify",
					issuer: ["https://issuer.test", "https://issuer-2.test"],
					audience: "https://api.test",
				},
			},
			...baseBody,
		});
		expect(result.success).toBe(true);
	});

	it("rejects an empty issuer list", () => {
		const result = AppConfigSchema.safeParse({
			oauth: { jwt: { ...hs256, mode: "verify", issuer: [], audience: "https://api.test" } },
			...baseBody,
		});
		expect(result.success).toBe(false);
	});

	it("rejects an issuer list carrying an empty entry", () => {
		const result = AppConfigSchema.safeParse({
			oauth: {
				jwt: {
					...hs256,
					mode: "verify",
					issuer: ["https://issuer.test", ""],
					audience: "https://api.test",
				},
			},
			...baseBody,
		});
		expect(result.success).toBe(false);
	});
});

describe("AppConfigSchema — logging", () => {
	const validBody = {
		oauth: { jwt: { mode: "insecure-decode" } },
		...baseBody,
	};

	it("defaults logging.level to info when the section is absent", () => {
		// The E2E overlay config is mounted OVER the template's application.conf,
		// so a key it does not repeat is simply absent — the section must default.
		const result = AppConfigSchema.parse(validBody);
		expect(result.logging).toEqual({ level: "info" });
	});

	it.each(["trace", "debug", "info", "warn", "error", "fatal", "silent"] as const)(
		"accepts logging.level=%s",
		(level) => {
			const result = AppConfigSchema.parse({ ...validBody, logging: { level } });
			expect(result.logging.level).toBe(level);
		},
	);

	it("rejects an unknown logging.level", () => {
		const result = AppConfigSchema.safeParse({ ...validBody, logging: { level: "verbose" } });
		expect(result.success).toBe(false);
	});
});

describe("AppConfigSchema — oauth.jwt.mode", () => {
	// Assert against the exported constant, not a copy of the string: the
	// operator-facing migration text is the contract, and a test that restates
	// it can drift from what the schema actually emits.
	const migration = JWT_MODE_MIGRATION_MESSAGE;

	it('defaults mode to "verify"', () => {
		const result = AppConfigSchema.parse({
			oauth: { jwt: { secret: SECRET, ...rfc9068 } },
			...baseBody,
		});
		expect(result.oauth.jwt?.mode).toBe("verify");
	});

	it("enforces the verify-mode requirements when mode is omitted", () => {
		// The default must not be a way to skip iss/aud: an omitted mode is
		// verify mode, so a config with no issuer still fails to parse.
		const result = AppConfigSchema.safeParse({
			oauth: { jwt: { secret: SECRET } },
			...baseBody,
		});
		expect(result.success).toBe(false);
	});

	it('accepts mode="insecure-decode" with no key material — the string itself is the consent', () => {
		const result = AppConfigSchema.safeParse({
			oauth: { jwt: { mode: "insecure-decode" } },
			...baseBody,
		});
		expect(result.success).toBe(true);
	});

	it("rejects an unknown mode value", () => {
		const result = AppConfigSchema.safeParse({
			oauth: { jwt: { mode: "decode", secret: SECRET, ...rfc9068 } },
			...baseBody,
		});
		expect(result.success).toBe(false);
	});

	it("rejects a boolean mode — an accidental env-var flip cannot select insecure-decode", () => {
		const result = AppConfigSchema.safeParse({
			oauth: { jwt: { mode: false, secret: SECRET, ...rfc9068 } },
			...baseBody,
		});
		expect(result.success).toBe(false);
	});

	// Driven off the exported list, not a copy of it: the removed keys are half
	// of the same contract the migration message is, and a key added to the
	// constant is covered here without anyone widening a literal in a test.
	it.each([...JWT_MODE_REMOVED_KEYS])(
		"hard-errors on the removed key %s with the migration message",
		(staleKey) => {
			const result = AppConfigSchema.safeParse({
				oauth: { jwt: { secret: SECRET, ...rfc9068, [staleKey]: true } },
				...baseBody,
			});
			expect(result.success).toBe(false);
			if (!result.success) {
				expect(result.error.issues.some((i) => i.message === migration)).toBe(true);
			}
		},
	);

	it("rejects validate / allowInsecureDecode as stale keys, not as a valid decode config", () => {
		const result = AppConfigSchema.safeParse({
			oauth: { jwt: { validate: false, allowInsecureDecode: true } },
			...baseBody,
		});
		expect(result.success).toBe(false);
		if (!result.success) {
			expect(result.error.issues.some((i) => i.message === migration)).toBe(true);
		}
	});
});

describe("AppConfigSchema — http bind address", () => {
	const validJwt = { algorithm: "HS256", secret: SECRET, mode: "verify", ...rfc9068 };

	it("defaults http.hostname to loopback when the http section is absent", () => {
		// A verifier is a sidecar by default: reachable only from the process
		// that enforces its decisions, not from every pod on the network.
		const result = AppConfigSchema.parse({ oauth: { jwt: validJwt }, ...baseBody });
		expect(result.http.hostname).toBe("127.0.0.1");
	});

	it("defaults http.hostname to loopback when the http section omits it", () => {
		const result = AppConfigSchema.parse({
			oauth: { jwt: validJwt },
			...baseBody,
			http: { port: 8080 },
		});
		expect(result.http.hostname).toBe("127.0.0.1");
	});

	it("accepts an explicit all-interfaces bind", () => {
		// Container deployments need it; it is an opt-in, not the default.
		const result = AppConfigSchema.parse({
			oauth: { jwt: validJwt },
			...baseBody,
			http: { hostname: "0.0.0.0" },
		});
		expect(result.http.hostname).toBe("0.0.0.0");
	});
});

describe("AppConfigSchema — http.callerAuth", () => {
	const validJwt = { algorithm: "HS256", secret: SECRET, mode: "verify", ...rfc9068 };

	it("leaves http.callerAuth absent when nothing configures it", () => {
		const result = AppConfigSchema.parse({ oauth: { jwt: validJwt }, ...baseBody });
		expect(result.http.callerAuth).toBeUndefined();
	});

	it("defaults the header name when only a token is configured", () => {
		const result = AppConfigSchema.parse({
			oauth: { jwt: validJwt },
			...baseBody,
			http: { callerAuth: { token: "s3cret" } },
		});
		expect(result.http.callerAuth).toEqual({ header: "x-caller-token", token: "s3cret" });
	});

	it("accepts an operator-chosen header name", () => {
		const result = AppConfigSchema.parse({
			oauth: { jwt: validJwt },
			...baseBody,
			http: { callerAuth: { header: "x-api-key", token: "s3cret" } },
		});
		expect(result.http.callerAuth?.header).toBe("x-api-key");
	});

	it("keeps the block usable when the token substitution resolved to nothing", () => {
		// HOCON `token = ${?HTTP_CALLER_AUTH_TOKEN}` leaves the key absent when the
		// variable is unset, while the surrounding block still exists because of
		// the header default. That must mean "not configured", not "malformed".
		const result = AppConfigSchema.parse({
			oauth: { jwt: validJwt },
			...baseBody,
			http: { callerAuth: { header: "x-caller-token" } },
		});
		expect(result.http.callerAuth?.token).toBeUndefined();
	});

	it("rejects an empty token rather than treating it as disabled", () => {
		// `HTTP_CALLER_AUTH_TOKEN=` substitutes an empty string, and booting
		// unauthenticated because a credential was exported empty would be a
		// silent failure.
		const result = AppConfigSchema.safeParse({
			oauth: { jwt: validJwt },
			...baseBody,
			http: { callerAuth: { token: "" } },
		});
		expect(result.success).toBe(false);
	});

	it("rejects an empty header name", () => {
		const result = AppConfigSchema.safeParse({
			oauth: { jwt: validJwt },
			...baseBody,
			http: { callerAuth: { header: "", token: "s3cret" } },
		});
		expect(result.success).toBe(false);
	});

	// `HTTP_CALLER_AUTH_TOKEN="   "`, a secret stored with its trailing
	// newline, or one holding a character above U+00FF boots a gate no request
	// can pass: HTTP strips the whitespace around a header value, refuses a
	// control character in one, and reads its bytes as Latin-1. A blank token
	// is refused too, however it is spelled.
	it.each([
		["   "],
		["s3cret "],
		["s3cret\n"],
		["s3\u0001cret"],
		["\u3000"],
		["\ufeffs3cret"],
		["\u00a0"],
	])("rejects the token %j, which no request can present", (token) => {
		const result = AppConfigSchema.safeParse({
			oauth: { jwt: validJwt },
			...baseBody,
			http: { callerAuth: { token } },
		});
		expect(result.success).toBe(false);
		// The key and the words the runtime guard uses: one shared check.
		expect(result.error?.issues).toEqual([
			expect.objectContaining({
				path: ["http", "callerAuth", "token"],
				message: expect.stringMatching(/^token must /),
			}),
		]);
	});

	it.each([
		["   ", "s3cret"],
		[" x-api-key", "s3cret"],
		["x api key", "s3cret"],
		// Checked with the gate off too, as the runtime guard checks it.
		["x api key", undefined],
	])("rejects the header name %j, which no request can carry (token %j)", (header, token) => {
		const result = AppConfigSchema.safeParse({
			oauth: { jwt: validJwt },
			...baseBody,
			http: { callerAuth: { header, token } },
		});
		expect(result.success).toBe(false);
		expect(result.error?.issues).toEqual([
			expect.objectContaining({
				path: ["http", "callerAuth", "header"],
				message: expect.stringMatching(/^header must /),
			}),
		]);
	});

	it.each([
		["s3 cret", "x-caller-token"],
		["s3\tcret", "X_Caller"],
		["s3crét", "x.api~key"],
	])("accepts the token %j with the header %j, which a request can present", (token, header) => {
		const result = AppConfigSchema.parse({
			oauth: { jwt: validJwt },
			...baseBody,
			http: { callerAuth: { header, token } },
		});
		expect(result.http.callerAuth).toEqual({ header, token });
	});

	// Each field is checked on its own, so every issue is reported at once.
	it("reports a bad header and a bad token together", () => {
		const result = AppConfigSchema.safeParse({
			oauth: { jwt: validJwt },
			...baseBody,
			http: { callerAuth: { header: 5, token: "   " } },
		});
		expect(result.error?.issues.map((issue) => issue.path.join("."))).toEqual([
			"http.callerAuth.header",
			"http.callerAuth.token",
		]);
	});
});

describe("AppConfigSchema — HS256 secret rotation", () => {
	const FUTURE = "2999-01-01T00:00:00Z";

	/** Parses an `oauth.jwt` block with the RFC 9068 fields already in place. */
	function parseJwt(jwt: Record<string, unknown>) {
		return AppConfigSchema.safeParse({
			oauth: { jwt: { algorithm: "HS256", mode: "verify", ...rfc9068, ...jwt } },
			...baseBody,
		});
	}

	it("accepts a rotation block and keeps it on the parsed config", () => {
		const previousSecrets = [{ kid: "v0", secret: OLD_SECRET, expiresAt: FUTURE }];
		const result = parseJwt({ secret: SECRET, kid: "v1", previousSecrets });
		expect(result.success).toBe(true);
		if (result.success) {
			expect(result.data.oauth.jwt?.previousSecrets).toEqual(previousSecrets);
			expect(result.data.oauth.jwt?.kid).toBe("v1");
		}
	});

	it("accepts a single-secret config unchanged", () => {
		const result = parseJwt({ secret: SECRET });
		expect(result.success).toBe(true);
		if (result.success) {
			expect(result.data.oauth.jwt?.previousSecrets).toBeUndefined();
		}
	});

	it("accepts an explicit empty list as 'nothing is being rotated'", () => {
		const result = parseJwt({ secret: SECRET, previousSecrets: [] });
		expect(result.success).toBe(true);
	});

	describe("null is not a spelling for omitted", () => {
		// The two boundaries must agree: `AppConfigSchema` serves config files and
		// `checkHs256Rotation` serves hand-built configs that never met it, and a
		// value one accepts while the other refuses is the divergence the runtime
		// guard exists to prevent.
		it("is refused by the schema, at the field the operator wrote", () => {
			const result = parseJwt({ secret: SECRET, previousSecrets: null });
			expect(result.success).toBe(false);
			if (!result.success) {
				expect(
					result.error.issues.some((i) => i.path.join(".") === "oauth.jwt.previousSecrets"),
				).toBe(true);
			}
		});

		it("is refused by the runtime guard the same way", () => {
			const checked = checkHs256Rotation({ secret: SECRET, previousSecrets: null });
			expect(checked.ok).toBe(false);
			expect(() => parseHs256Rotation({ secret: SECRET, previousSecrets: null })).toThrow(
				/^oauth\.jwt\.previousSecrets must be an array/,
			);
		});

		it("leaves the two boundaries agreeing on every spelling of 'nothing'", () => {
			// undefined and [] pass both; null passes neither.
			for (const previousSecrets of [undefined, []]) {
				expect(parseJwt({ secret: SECRET, previousSecrets }).success).toBe(true);
				expect(checkHs256Rotation({ secret: SECRET, previousSecrets }).ok).toBe(true);
			}
			expect(parseJwt({ secret: SECRET, previousSecrets: null }).success).toBe(false);
			expect(checkHs256Rotation({ secret: SECRET, previousSecrets: null }).ok).toBe(false);
		});
	});

	it("requires a kid once a previous secret is configured", () => {
		const result = parseJwt({
			secret: SECRET,
			previousSecrets: [{ kid: "v0", secret: OLD_SECRET, expiresAt: FUTURE }],
		});
		expect(result.success).toBe(false);
		if (!result.success) {
			expect(result.error.issues.some((i) => i.path.join(".") === "oauth.jwt.kid")).toBe(true);
		}
	});

	it("caps previousSecrets, reporting at the field the operator wrote", () => {
		const result = parseJwt({
			secret: SECRET,
			kid: "current",
			previousSecrets: Array.from({ length: MAX_PREVIOUS_SECRETS + 1 }, (_, i) => ({
				kid: `v${i}`,
				secret: OLD_SECRET,
				expiresAt: FUTURE,
			})),
		});
		expect(result.success).toBe(false);
		if (!result.success) {
			expect(
				result.error.issues.some((i) => i.path.join(".") === "oauth.jwt.previousSecrets"),
			).toBe(true);
		}
	});

	it("reports a malformed entry at its own index", () => {
		const result = parseJwt({
			secret: SECRET,
			kid: "v1",
			previousSecrets: [{ kid: "v0", secret: OLD_SECRET, expiresAt: "soon" }],
		});
		expect(result.success).toBe(false);
		if (!result.success) {
			expect(
				result.error.issues.some(
					(i) => i.path.join(".") === "oauth.jwt.previousSecrets.0.expiresAt",
				),
			).toBe(true);
		}
	});

	/** Parses an asymmetric block carrying whatever `previousSecrets` is given. */
	function parseAsymmetric(previousSecrets: unknown) {
		return AppConfigSchema.safeParse({
			oauth: {
				jwt: {
					algorithm: "EdDSA",
					mode: "verify",
					...rfc9068,
					publicKey: "-----BEGIN PUBLIC KEY-----",
					previousSecrets,
				},
			},
			...baseBody,
		});
	}

	it.each([
		["a populated list", [{ kid: "v0", secret: OLD_SECRET, expiresAt: FUTURE }]],
		// The empty list is the case a config snippet is most likely to carry, and
		// it is refused too: the guard is on the key being present, not on it
		// having entries. Any doc example must therefore keep this key out of a
		// block an operator could copy for an asymmetric algorithm.
		["an empty list", []],
	])("refuses previousSecrets under an asymmetric algorithm — %s", (_label, previousSecrets) => {
		// Mirrors auth.provider's guard: the asymmetric algorithms rotate through
		// the JWKS, so a leftover HS256 rotation block would be silently dropped.
		const result = parseAsymmetric(previousSecrets);
		expect(result.success).toBe(false);
		if (!result.success) {
			expect(result.error.issues.some((i) => i.message.includes("previousSecrets"))).toBe(true);
		}
	});

	it("accepts an asymmetric config that simply omits previousSecrets", () => {
		expect(parseAsymmetric(undefined).success).toBe(true);
	});

	it("accepts kid under an asymmetric algorithm — ignored, never a boot failure", () => {
		// `kid` is HS256-only in effect, but jose matches it against the fetched
		// JWKS, so leaving it on an asymmetric config must not refuse the boot.
		const result = AppConfigSchema.safeParse({
			oauth: {
				jwt: {
					algorithm: "EdDSA",
					mode: "verify",
					...rfc9068,
					publicKey: "-----BEGIN PUBLIC KEY-----",
					kid: "v1",
				},
			},
			...baseBody,
		});
		expect(result.success).toBe(true);
	});

	it("leaves the rotation block alone in insecure-decode mode", () => {
		// Nothing verifies a signature there, so no key material is checked at all.
		const result = AppConfigSchema.safeParse({
			oauth: { jwt: { algorithm: "HS256", mode: "insecure-decode" } },
			...baseBody,
		});
		expect(result.success).toBe(true);
	});
});

describe("AppConfigSchema — the verify block's default names every knob", () => {
	/*
	 * The `verify` block is produced by two different pieces of code:
	 *
	 *   - the block is PRESENT (`verify {}`) → each key's own `boundedNumber`
	 *     runs, and `resolveBound(undefined, spec)` returns that spec's fallback;
	 *   - the block is ABSENT → zod takes the `.default(() => ({…}))` object
	 *     VERBATIM, without parsing it back through the shape, so a key missing
	 *     from that literal is `undefined` rather than defaulted.
	 *
	 * A knob added to the shape but not to the literal would work in every test
	 * that writes `verify: {…}` and silently disappear for a deployment that
	 * omits the block, the common case since an overlay config only repeats the
	 * sections it changes. Comparing the two productions as an equality, not as
	 * a list of keys, catches a knob added to the shape alone.
	 */
	const validJwt = { algorithm: "HS256", secret: SECRET, mode: "verify", ...rfc9068 };

	const parseWith = (verify?: Record<string, unknown>) =>
		AppConfigSchema.parse({
			oauth: { jwt: validJwt },
			...baseBody,
			...(verify === undefined ? {} : { verify }),
		});

	it("answers identically whether the block is absent or empty", () => {
		// Verified by mutation, not by hope: deleting one line from the
		// `.default()` literal fails this case and the one below it.
		expect(parseWith(undefined).verify).toEqual(parseWith({}).verify);
	});

	it("carries every knob the shape declares, at its documented default", () => {
		// Spelled out as well as compared, so the equality above cannot pass by
		// both productions being wrong in the same way.
		expect(parseWith(undefined).verify).toEqual({
			maxBatchSize: DEFAULT_MAX_BATCH_SIZE,
			maxBodyBytes: DEFAULT_MAX_BODY_BYTES,
			maxResourceLength: DEFAULT_MAX_RESOURCE_LENGTH,
			maxActionLength: DEFAULT_MAX_ACTION_LENGTH,
			maxContextEntries: DEFAULT_MAX_CONTEXT_ENTRIES,
			maxContextValueLength: DEFAULT_MAX_CONTEXT_VALUE_LENGTH,
			collectorTimeoutMs: DEFAULT_COLLECTOR_TIMEOUT_MS,
			ruleTimeoutMs: DEFAULT_RULE_TIMEOUT_MS,
			evaluateDeadlineMs: DEFAULT_EVALUATE_DEADLINE_MS,
			collectorDeadlineMs: DEFAULT_COLLECT_DEADLINE_MS,
			collectorConcurrency: DEFAULT_COLLECTOR_CONCURRENCY,
			batchConcurrency: DEFAULT_BATCH_CONCURRENCY,
			credentialToCollectors: "never",
			evaluationInResponse: "omit",
		});
	});

	it("names each knob in the block whose keys came from the shape", () => {
		// Keyed off the EMPTY-block production, whose keys come from the shape
		// rather than from the literal, so a knob the literal omits is caught;
		// iterating the absent-block production would skip it silently.
		//
		// `toBeDefined`, not `toBeTypeOf("number")`: the block carries
		// non-numeric knobs (`credentialToCollectors`, `evaluationInResponse`).
		// The value-level agreement is the equality test above.
		const fromShape = parseWith({}).verify as Record<string, unknown>;
		const fromDefault = parseWith(undefined).verify as Record<string, unknown>;

		for (const key of Object.keys(fromShape)) {
			expect(
				fromDefault[key],
				`verify.${key} is missing from the block's .default() literal`,
			).toBeDefined();
		}
	});
});

describe("AppConfigSchema — the JWKS fetch timeout and the collector budgets are bounded above", () => {
	// Node clamps a `setTimeout` delay above 2^31 - 1 to ~1 ms. Without the
	// ceiling, a collectorTimeoutMs of 3_000_000_000 would pass validation and
	// become a ~1 ms timer: every collector that waits on I/O would time out
	// and its decision be denied with collector_timeout, and a jwksTimeoutMs
	// past it would abort every JWKS fetch — a validated configuration
	// producing an outage.
	const MAX_TIMER = 2_147_483_647;
	const validJwt = { algorithm: "HS256", secret: SECRET, mode: "verify", ...rfc9068 };
	const rs256 = {
		algorithm: "RS256",
		mode: "verify",
		jwksUri: "https://issuer.test/jwks.json",
		...rfc9068,
	};

	it("accepts each of them at the timer ceiling", () => {
		const result = AppConfigSchema.safeParse({
			oauth: { jwt: { ...rs256, jwksTimeoutMs: MAX_TIMER } },
			...baseBody,
			verify: { collectorTimeoutMs: MAX_TIMER, collectorDeadlineMs: MAX_TIMER },
		});
		expect(result.success).toBe(true);
	});

	it.each([
		[
			"oauth.jwt.jwksTimeoutMs",
			{ oauth: { jwt: { ...rs256, jwksTimeoutMs: MAX_TIMER + 1 } }, ...baseBody },
		],
		[
			"verify.collectorTimeoutMs",
			{ oauth: { jwt: validJwt }, ...baseBody, verify: { collectorTimeoutMs: MAX_TIMER + 1 } },
		],
		[
			"verify.collectorDeadlineMs",
			{ oauth: { jwt: validJwt }, ...baseBody, verify: { collectorDeadlineMs: MAX_TIMER + 1 } },
		],
	])("rejects %s above the timer ceiling", (_label, body) => {
		expect(AppConfigSchema.safeParse(body).success).toBe(false);
	});
});

describe("AppConfigSchema — batch decision concurrency", () => {
	const validJwt = { algorithm: "HS256", secret: SECRET, mode: "verify", ...rfc9068 };

	const parseVerify = (verify: Record<string, unknown>) =>
		AppConfigSchema.safeParse({ oauth: { jwt: validJwt }, ...baseBody, verify });

	it("defaults to the shipped bound", () => {
		const result = AppConfigSchema.parse({ oauth: { jwt: validJwt }, ...baseBody });
		expect(result.verify.batchConcurrency).toBe(DEFAULT_BATCH_CONCURRENCY);
	});

	it("takes an operator-set bound, coercing the string a HOCON env substitution produces", () => {
		const result = parseVerify({ batchConcurrency: "4" });
		expect(result.success).toBe(true);
		if (result.success) {
			expect(result.data.verify.batchConcurrency).toBe(4);
		}
	});

	it.each([
		["zero — a batch that decides nothing", 0],
		["a negative bound", -1],
		["a fractional bound", 1.5],
		["a non-numeric bound", "abc"],
		["an empty string — `VAR=` substituted", ""],
	])("rejects %s", (_label, batchConcurrency) => {
		expect(parseVerify({ batchConcurrency }).success).toBe(false);
	});
});

describe("AppConfigSchema — token authenticator selection", () => {
	const jwt = { secret: SECRET, mode: "verify", ...rfc9068 };

	it("defaults oauth.authenticator to jwt", () => {
		const config = AppConfigSchema.parse({ oauth: { jwt }, ...baseBody });
		expect(config.oauth.authenticator).toBe("jwt");
	});

	it("accepts another authenticator with no oauth.jwt block, keeping its own sub-block", () => {
		const config = AppConfigSchema.parse({
			oauth: { authenticator: "introspection", introspection: { endpoint: "https://idp.test/x" } },
			...baseBody,
		});
		expect(config.oauth.authenticator).toBe("introspection");
		expect(config.oauth.jwt).toBeUndefined();
		expect((config.oauth as Record<string, unknown>).introspection).toEqual({
			endpoint: "https://idp.test/x",
		});
	});

	it('refuses oauth.authenticator = "jwt" without oauth.jwt, at oauth.jwt', () => {
		const result = AppConfigSchema.safeParse({ oauth: { authenticator: "jwt" }, ...baseBody });
		expect(result.success).toBe(false);
		if (result.success) return;
		expect(result.error.issues).toContainEqual(
			expect.objectContaining({
				path: ["oauth", "jwt"],
				message: 'oauth.jwt is required when oauth.authenticator is "jwt"',
			}),
		);
	});

	it("refuses the defaulted jwt authenticator without oauth.jwt with the same issue", () => {
		const result = AppConfigSchema.safeParse({ oauth: {}, ...baseBody });
		expect(result.success).toBe(false);
		if (result.success) return;
		expect(result.error.issues).toContainEqual(
			expect.objectContaining({
				path: ["oauth", "jwt"],
				message: 'oauth.jwt is required when oauth.authenticator is "jwt"',
			}),
		);
	});

	it("refuses an empty oauth.authenticator, at oauth.authenticator", () => {
		const result = AppConfigSchema.safeParse({ oauth: { authenticator: "", jwt }, ...baseBody });
		expect(result.success).toBe(false);
		if (result.success) return;
		expect(result.error.issues).toContainEqual(
			expect.objectContaining({
				path: ["oauth", "authenticator"],
				message: "oauth.authenticator must be a non-empty string",
			}),
		);
	});

	it("still validates the jwt block when jwt is selected by name", () => {
		const result = AppConfigSchema.safeParse({
			oauth: { authenticator: "jwt", jwt: { mode: "verify", ...rfc9068 } },
			...baseBody,
		});
		expect(result.success).toBe(false);
		if (result.success) return;
		expect(result.error.issues.map((i) => i.message)).toContain("secret is required for HS256");
	});
});

describe("AppConfigSchema — audienceClaim and an unpinned typ", () => {
	const jwt = { secret: SECRET, mode: "verify", ...rfc9068 };

	it("defaults oauth.jwt.audienceClaim to aud", () => {
		const config = AppConfigSchema.parse({ oauth: { jwt }, ...baseBody });
		expect(config.oauth.jwt?.audienceClaim).toBe("aud");
	});

	it("takes another claim name — azp for a Clerk session token, client_id for a Cognito access token", () => {
		const config = AppConfigSchema.parse({
			oauth: { jwt: { ...jwt, audienceClaim: "azp" } },
			...baseBody,
		});
		expect(config.oauth.jwt?.audienceClaim).toBe("azp");
	});

	it.each([
		["an empty string", ""],
		["a number", 42],
	])("refuses %s as audienceClaim, at oauth.jwt.audienceClaim", (_label, audienceClaim) => {
		const result = AppConfigSchema.safeParse({
			oauth: { jwt: { ...jwt, audienceClaim } },
			...baseBody,
		});
		expect(result.success).toBe(false);
		if (result.success) return;
		expect(result.error.issues).toContainEqual(
			expect.objectContaining({
				path: ["oauth", "jwt", "audienceClaim"],
				message: "audienceClaim must be a non-empty string",
			}),
		);
	});

	it('accepts tokenType = "*", the explicit opt-out of pinning the typ header', () => {
		const config = AppConfigSchema.parse({
			oauth: { jwt: { ...jwt, tokenType: "*" } },
			...baseBody,
		});
		expect(config.oauth.jwt?.tokenType).toBe("*");
	});
});

describe("AppConfigSchema — oauth.jwt under another authenticator, and in insecure-decode mode", () => {
	it("refuses a jwt block when another authenticator is selected, at oauth.jwt", () => {
		// The block would be carried unread — a leftover, or a mistake — and a
		// parsed type that says otherwise would lie about it. Refused by name,
		// pointing at the sub-block the selected authenticator does read.
		const result = AppConfigSchema.safeParse({
			oauth: { authenticator: "introspection", jwt: { algorithm: "RS256", mode: "verify" } },
			...baseBody,
		});
		expect(result.success).toBe(false);
		if (result.success) return;
		expect(result.error.issues).toContainEqual(
			expect.objectContaining({
				path: ["oauth", "jwt"],
				message:
					'oauth.jwt is not read when oauth.authenticator is "introspection"; move its keys under oauth.introspection',
			}),
		);
	});

	it("still refuses a malformed audienceClaim in insecure-decode mode when jwt is selected", () => {
		const result = AppConfigSchema.safeParse({
			oauth: { jwt: { mode: "insecure-decode", audienceClaim: 42 } },
			...baseBody,
		});
		expect(result.success).toBe(false);
		if (result.success) return;
		expect(result.error.issues).toContainEqual(
			expect.objectContaining({ path: ["oauth", "jwt", "audienceClaim"] }),
		);
	});
});

describe("AppConfigSchema — verify.evaluateDeadlineMs", () => {
	const jwt = { secret: SECRET, mode: "verify", ...rfc9068 };

	it("defaults to the collect deadline's value", () => {
		const config = AppConfigSchema.parse({ oauth: { jwt }, ...baseBody });
		expect(config.verify.evaluateDeadlineMs).toBe(DEFAULT_EVALUATE_DEADLINE_MS);
	});

	it("coerces the string a HOCON env substitution produces", () => {
		const config = AppConfigSchema.parse({
			oauth: { jwt },
			verify: { evaluateDeadlineMs: "900" },
			...baseBody,
		});
		expect(config.verify.evaluateDeadlineMs).toBe(900);
	});

	it("refuses zero and a deadline past what a timer can hold", () => {
		for (const evaluateDeadlineMs of [0, MAX_TIMER_MS + 1]) {
			const result = AppConfigSchema.safeParse({
				oauth: { jwt },
				verify: { evaluateDeadlineMs },
				...baseBody,
			});
			expect(result.success).toBe(false);
		}
	});
});

describe("AppConfigSchema — verify.ruleTimeoutMs", () => {
	const jwt = { secret: SECRET, mode: "verify", ...rfc9068 };

	it("defaults to the collector timeout's value", () => {
		const config = AppConfigSchema.parse({ oauth: { jwt }, ...baseBody });
		expect(config.verify.ruleTimeoutMs).toBe(DEFAULT_RULE_TIMEOUT_MS);
	});

	it("coerces the string a HOCON env substitution produces", () => {
		const config = AppConfigSchema.parse({
			oauth: { jwt },
			verify: { ruleTimeoutMs: "250" },
			...baseBody,
		});
		expect(config.verify.ruleTimeoutMs).toBe(250);
	});

	it("refuses zero and a budget past what a timer can hold", () => {
		for (const ruleTimeoutMs of [0, MAX_TIMER_MS + 1]) {
			const result = AppConfigSchema.safeParse({
				oauth: { jwt },
				verify: { ruleTimeoutMs },
				...baseBody,
			});
			expect(result.success).toBe(false);
		}
	});
});
