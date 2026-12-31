// SPDX-FileCopyrightText: 2026 1o1 Co. Ltd.
// SPDX-License-Identifier: Apache-2.0

/*
 * The names of the built-in JWT algorithms, stated once: `AppConfigSchema`
 * holds a config that names one to its key fields, and
 * `builtinKeyResolversModule` registers a resolver for each.
 *
 * Dependency-free, so the schema can import it.
 */

/** The ML-DSA parameter sets (RFC 9964), which not every supported Node.js can verify. */
export const ML_DSA_ALGORITHMS = ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"] as const;

/** The built-in algorithms verified with a public key, from a JWKS or a PEM. */
export const ASYMMETRIC_ALGORITHMS = [
	"RS256",
	"ES256",
	"ES384",
	"EdDSA",
	...ML_DSA_ALGORITHMS,
] as const;

/** Whether `algorithm` is a built-in one verified with a public key. */
export function isBuiltinAsymmetricAlgorithm(algorithm: string): boolean {
	return (ASYMMETRIC_ALGORITHMS as readonly string[]).includes(algorithm);
}
