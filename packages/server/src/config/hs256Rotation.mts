// SPDX-FileCopyrightText: 2026 1o1 Co. Ltd.
// SPDX-License-Identifier: Apache-2.0

/*
 * The HS256 signing-secret contract: the config shape a deployment writes to
 * hold a retired secret alongside the current one, and the checks that shape
 * must pass before any of it becomes key material, the entropy floor every one
 * of those secrets clears included.
 *
 * With exactly one secret, rotating means every token minted under the old one
 * is refused the instant the provider switches: the two services restart in
 * lockstep, and everything in flight is denied in between.
 *
 * The wire shape is auth.provider's (`previousSecrets`, each entry `kid` +
 * `secret` + `expiresAt`, the current secret named by its own `kid`, in its
 * `packages/core/src/keys/factory.mts`), so an operator rotating the pair
 * writes the same fields on both sides. So is the entropy floor;
 * `MIN_SECRET_ENTROPY_BYTES` in `config/defaults.mts` states why.
 *
 * The floor covers `oauth.jwt.secret` and every `previousSecrets` entry alike:
 * a retired secret verifies for its whole overlap window, so it can mint tokens
 * exactly as the current one can, and one rule over both keeps either from
 * quietly becoming the laxer half.
 *
 * `oauth.jwt.secretEncoding` says how every one of those strings becomes key
 * bytes (`config/secretEncoding.mts`). It is checked first, and the floor is
 * then judged on the bytes the encoding yields: under `hex` and `base64` that is
 * the decoded length, under the default `utf8` the smallest plausible reading
 * (`config/secretEntropy.mts`). A string that does not decode is refused here,
 * naming its key, so no boundary has to decode a value it cannot read.
 *
 * Dependency-free: `AppConfigSchema` imports it so a malformed rotation block
 * fails at config-parse time (at boot) rather than at the first request, and
 * config-only consumers of the schema must not pull jose or express in behind
 * it. The HS256 `KeyResolverFactory` in `jwt/` re-checks at construction through
 * this same function (AGENTS.md, "Two-Boundary Config Validation"). It lives in
 * `config/` so the dependency runs one way, `jwt/` → `config/`.
 */

import { MAX_PREVIOUS_SECRETS, MIN_SECRET_ENTROPY_BYTES } from "./defaults.mjs";
import { checkSecretEncoding, decodeSecret, type SecretEncoding } from "./secretEncoding.mjs";
import { describeWeakSecret, measureSecretEntropyBytes } from "./secretEntropy.mjs";

/**
 * One retired secret and the window it stays a verification key for.
 *
 * `expiresAt` is an ISO 8601 timestamp rather than a duration because it states
 * a moment both services can be pointed at: the operator sets the same value on
 * the provider, and the overlap window then closes on its own. It is read at
 * verification time, not at boot — a long-running verifier must see the window
 * end without a restart.
 */
export interface Hs256PreviousSecret {
	kid: string;
	secret: string;
	expiresAt: string;
}

/*
 * The name `previousSecrets` is auth.provider's, kept on purpose. On a verifier
 * the list is "every secret accepted besides the current one", not strictly the
 * retired ones: an outage-free rotation stages the INCOMING secret here before
 * the provider has signed with it, and only afterwards demotes the outgoing one
 * into the same list. Both halves are one mechanism, accepting a secret that is
 * not the one named by `kid`, so they share one field.
 */

/**
 * The rotation-carrying subset of an `oauth.jwt` block, deliberately loose:
 * {@link checkHs256Rotation} exists precisely for configs whose static types
 * cannot be trusted — `createApp` accepts hand-built objects, and a JavaScript
 * caller can put anything at `previousSecrets`.
 */
export interface Hs256RotationConfig {
	/**
	 * The current secret. Read here only to hold it to the entropy floor; an
	 * absent one is reported by each boundary's own "secret is required for
	 * HS256".
	 */
	secret?: string;
	/**
	 * Names the secret the issuer currently signs with. Optional: with no `kid`
	 * configured the header is not consulted at all. Required once
	 * `previousSecrets` is non-empty, since nothing else tells the current secret
	 * apart from the retired ones.
	 */
	kid?: string;
	previousSecrets?: unknown;
	/**
	 * How `secret` and every `previousSecrets[].secret` is read as key bytes.
	 * `unknown` because a hand-built config is not held to its static type;
	 * absent means `"utf8"`.
	 */
	secretEncoding?: unknown;
}

/** One rejected field, at the path inside the JWT block where it was written. */
export interface Hs256RotationIssue {
	/** Path relative to the `oauth.jwt` block, e.g. `["previousSecrets", 0, "kid"]`. */
	path: (string | number)[];
	/** Operator-facing reason, naming the field the same way the path does. */
	message: string;
}

/** The narrowed rotation config, once every check has passed. */
export interface Hs256Rotation {
	/** The reading that turns each secret string into key bytes. */
	secretEncoding: SecretEncoding;
	kid?: string;
	previousSecrets: Hs256PreviousSecret[];
}

/**
 * Outcome of {@link checkHs256Rotation}: the narrowed config, or every reason
 * it was refused. A result rather than a throw because the schema reports these
 * as zod issues among others, at the paths the operator wrote — and all of them
 * at once, so a rotation block with two mistakes takes one round trip to fix.
 */
export type Hs256RotationCheck =
	| ({ ok: true } & Hs256Rotation)
	| { ok: false; issues: Hs256RotationIssue[] };

/** True for a value that is a usable non-empty string. */
function isNonEmptyString(value: unknown): value is string {
	return typeof value === "string" && value.length > 0;
}

/**
 * Holds one secret to the entropy floor, collecting an issue at the path the
 * operator wrote when it falls short. True when the secret may go on to become
 * key material.
 *
 * Applied identically to `oauth.jwt.secret` and to every `previousSecrets[].secret`
 * — see the note at the top of this file on why that is one rule and not two.
 */
function clearsEntropyFloor(
	secret: string,
	field: string,
	path: (string | number)[],
	encoding: SecretEncoding,
	issues: Hs256RotationIssue[],
): boolean {
	let actualBytes: number;
	if (encoding === "utf8") {
		actualBytes = measureSecretEntropyBytes(secret);
	} else {
		const decoded = decodeSecret(secret, encoding);
		if (decoded === undefined) {
			// Names the reading, never the value, for the same reason as below.
			issues.push({ path, message: `${field} is not ${encoding}, which secretEncoding names` });
			return false;
		}
		actualBytes = decoded.length;
	}
	if (actualBytes >= MIN_SECRET_ENTROPY_BYTES) {
		return true;
	}
	// The message carries the measurement, never the value: unlike `expiresAt`
	// below, echoing this back would put the secret in a log line.
	issues.push({ path, message: describeWeakSecret(field, actualBytes, encoding) });
	return false;
}

/**
 * Validates one `previousSecrets` entry into the collector, returning the
 * narrowed entry or `undefined` when it contributed an issue instead.
 */
function checkEntry(
	entry: unknown,
	index: number,
	encoding: SecretEncoding | undefined,
	issues: Hs256RotationIssue[],
): Hs256PreviousSecret | undefined {
	const at = (field?: string): (string | number)[] =>
		field === undefined ? ["previousSecrets", index] : ["previousSecrets", index, field];
	const label = `previousSecrets[${index}]`;

	if (typeof entry !== "object" || entry === null || Array.isArray(entry)) {
		issues.push({
			path: at(),
			message: `${label} must be an object with kid, secret and expiresAt`,
		});
		return undefined;
	}
	const raw = entry as Record<string, unknown>;
	let ok = true;
	for (const field of ["kid", "secret"] as const) {
		if (!isNonEmptyString(raw[field])) {
			issues.push({ path: at(field), message: `${label}.${field} must be a non-empty string` });
			ok = false;
		}
	}
	// Only once the secret is known to be a string, and reported alone: a value
	// that is not a string has nothing to measure, and saying so twice would make
	// one mistake look like two.
	if (
		encoding !== undefined &&
		isNonEmptyString(raw.secret) &&
		!clearsEntropyFloor(raw.secret, `${label}.secret`, at("secret"), encoding, issues)
	) {
		ok = false;
	}
	if (!isNonEmptyString(raw.expiresAt)) {
		issues.push({
			path: at("expiresAt"),
			message: `${label}.expiresAt must be a non-empty ISO 8601 timestamp`,
		});
		ok = false;
	} else if (Number.isNaN(Date.parse(raw.expiresAt))) {
		// The value is the operator's own config, not key material, so echoing it
		// is what makes a typo obvious.
		issues.push({
			path: at("expiresAt"),
			message: `${label}.expiresAt is not a valid timestamp: ${JSON.stringify(raw.expiresAt)}`,
		});
		ok = false;
	}
	if (!ok) {
		return undefined;
	}
	return {
		kid: raw.kid as string,
		secret: raw.secret as string,
		expiresAt: raw.expiresAt as string,
	};
}

/**
 * Applies the HS256 secret contract to an `oauth.jwt` block: the rotation shape,
 * and the entropy floor over `secret` and every `previousSecrets[].secret`. A
 * config with no rotation at all still passes through the floor.
 *
 * An *absent* `previousSecrets` means "no rotation configured", so an operator
 * closing a window deletes the block; `[]` says the same explicitly. Anything
 * else that is not a list is refused rather than ignored: dropping it would
 * leave the verifier holding one secret while the config visibly says
 * otherwise.
 *
 * `null` is NOT a second spelling for absent, unlike in auth.provider's
 * `narrowPreviousSecretsArray` (which reads it as an explicit opt-out). That is
 * the one place the port differs; the `{ kid, secret, expiresAt }` triple and
 * the kid-overlap semantics are the same. Why:
 *
 * 1. `AppConfigSchema` types the field `z.array(...).optional()`, which rejects
 *    `null` before this function is reached. Accepting it here would give a
 *    hand-built config a different answer than a parsed one.
 * 2. In `AppConfigSchema`, no other optional key in the `oauth.jwt` block has a
 *    `null` spelling.
 * 3. A `null` in a config was almost certainly produced, not written (an
 *    unrendered template value, a missing env var, a serializer emitting the
 *    key anyway). Reading it as "nothing is being rotated" boots a verifier that
 *    denies every token signed with the retired secret the moment the provider
 *    cuts over. Failing at boot names the key instead.
 */
export function checkHs256Rotation(config: Hs256RotationConfig): Hs256RotationCheck {
	const issues: Hs256RotationIssue[] = [];
	const { kid, secret } = config;

	// First, because it decides how every secret below is read. A value that is
	// not a reading leaves nothing to decode with, so the secrets are not
	// measured and the one mistake is reported once.
	const encodingCheck = checkSecretEncoding(config.secretEncoding);
	if (!encodingCheck.ok) {
		issues.push({ path: ["secretEncoding"], message: encodingCheck.message });
	}
	const encoding = encodingCheck.ok ? encodingCheck.encoding : undefined;

	if (kid !== undefined && !isNonEmptyString(kid)) {
		issues.push({ path: ["kid"], message: "kid must be a non-empty string" });
	}

	// The current secret clears the same floor as the retired ones.
	// Absent or empty is somebody else's issue — `AppConfigSchema` and the HS256
	// `KeyResolverFactory` each say `secret is required for HS256` — so this adds
	// nothing there rather than reporting one missing key twice.
	if (encoding !== undefined && isNonEmptyString(secret)) {
		clearsEntropyFloor(secret, "secret", ["secret"], encoding, issues);
	}

	const raw = config.previousSecrets;
	const previousSecrets: Hs256PreviousSecret[] = [];
	if (raw !== undefined) {
		if (!Array.isArray(raw)) {
			issues.push({
				path: ["previousSecrets"],
				message:
					"previousSecrets must be an array of { kid, secret, expiresAt } entries, " +
					"or omitted entirely when nothing is being rotated — null is not a spelling " +
					"for omitted",
			});
		} else if (raw.length > MAX_PREVIOUS_SECRETS) {
			// Checked before the entries, and reported alone: the cap is about how
			// much work one verification may cost, so a list that exceeds it is
			// refused whatever the entries look like.
			issues.push({
				path: ["previousSecrets"],
				message:
					`previousSecrets accepts at most ${MAX_PREVIOUS_SECRETS} entries, got ${raw.length} — ` +
					"a token carrying no kid is tried against every configured secret, so the list " +
					"length is the per-verification work bound",
			});
		} else {
			const seen = new Set<string>(isNonEmptyString(kid) ? [kid] : []);
			for (const [index, entry] of raw.entries()) {
				// Without a usable encoding the entries are still shape-checked, but
				// their secrets are not measured: the refusal above already fails the
				// whole config.
				const checked = checkEntry(entry, index, encoding, issues);
				if (checked === undefined) {
					continue;
				}
				if (seen.has(checked.kid)) {
					// Two secrets under one kid make kid lookup ambiguous, and the
					// overlap window of whichever loses is silently unenforced.
					issues.push({
						path: ["previousSecrets", index, "kid"],
						message: `previousSecrets[${index}].kid duplicates another configured kid: ${JSON.stringify(checked.kid)}`,
					});
					continue;
				}
				seen.add(checked.kid);
				previousSecrets.push(checked);
			}
		}
	}

	if (previousSecrets.length > 0 && !isNonEmptyString(kid)) {
		issues.push({
			path: ["kid"],
			message:
				"kid is required when previousSecrets is configured — it names the secret the " +
				"issuer signs with today, which is what tells it apart from the retired ones",
		});
	}

	if (issues.length > 0) {
		return { ok: false, issues };
	}
	// `encoding` is defined here: an invalid one put an issue in the list above.
	const resolved = encoding as SecretEncoding;
	return kid === undefined
		? { ok: true, secretEncoding: resolved, previousSecrets }
		: { ok: true, secretEncoding: resolved, kid, previousSecrets };
}

/** Outcome of {@link checkNoHs256Rotation}: nothing to refuse, or the one refusal. */
export type NoHs256RotationCheck = { ok: true } | { ok: false; issue: Hs256RotationIssue };

/**
 * Refuses a `previousSecrets` left beside a built-in asymmetric algorithm.
 * Those rotate through the JWKS the provider publishes, so the block configures
 * nothing — and being silently dropped is how an operator ends up believing a
 * rotation is covered when it is not. Mirrors auth.provider's guard in the other
 * direction.
 *
 * The check is on the key being present, not on it having entries: `[]` and
 * `null` are refused too.
 */
export function checkNoHs256Rotation(
	algorithm: string,
	config: Pick<Hs256RotationConfig, "previousSecrets">,
): NoHs256RotationCheck {
	if (config.previousSecrets === undefined) {
		return { ok: true };
	}
	return {
		ok: false,
		issue: {
			path: ["previousSecrets"],
			message:
				`previousSecrets is not valid for ${algorithm} — it is the HS256 ` +
				"rotation field. Asymmetric keys rotate through the JWKS at jwksUri, which " +
				"carries every key the issuer currently publishes.",
		},
	};
}

/**
 * {@link checkHs256Rotation} for callers that cannot collect issues — throws the
 * first refusal with the same wording the schema reports, prefixed with the
 * config path so both boundaries name the key the operator actually wrote.
 *
 * @param path Config path of the JWT block at the calling boundary. `createApp`
 * hands the `oauth.jwt` block to the `KeyResolverFactory`, so that is the
 * default; a custom factory reached by another path passes its own.
 */
export function parseHs256Rotation(config: Hs256RotationConfig, path = "oauth.jwt"): Hs256Rotation {
	const checked = checkHs256Rotation(config);
	if (!checked.ok) {
		const [first] = checked.issues;
		throw new Error(`${path}.${first?.message ?? "previousSecrets is invalid"}`);
	}
	const { ok: _ok, ...rotation } = checked;
	return rotation;
}
