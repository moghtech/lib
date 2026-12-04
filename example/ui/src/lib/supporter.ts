import type { RootKeys } from "mogh_supporter";

/**
 * The app the supporter key is for. The example plays `komodo`: the
 * key of mogh_supporter's fixture, which the server tests configure,
 * is for it. An app passes its own name.
 */
export const SUPPORTER_APP = "komodo";

/**
 * The release date of this build, never the current date: the
 * `releaseDate` of package.json, which vite.config.ts defines with
 * `mogh_supporter/vite`.
 */
export const RELEASE_DATE: string = __RELEASE_DATE__;

/**
 * The root keys supporter keys are verified under, hardcoded like an
 * app hardcodes its own root keys of mogh.tech (the same ones as its
 * server, `supporter_root_keys` in `server/src/auth.rs`). The example
 * is no release: it trusts the test root of mogh_supporter's fixture,
 * which a release must never.
 *
 * The entry is the root's Ed25519 public key, a `.`, and its
 * ML-DSA-65 public key, as an app gives a root key which signs with
 * both: only a key with both signatures of the root shows a badge.
 */
export const SUPPORTER_ROOT_KEYS: RootKeys = Object.freeze([
  // The test root, with the id fe812c12f3ab4ce6.
  "MCowBQYDK2VwAyEA6kpsY+KcUgq+9VB7Ey7F+ZVHdq6+vnuSQh7qaRRG0iw=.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",
]);
