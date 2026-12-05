import { test } from "node:test";
import assert from "node:assert/strict";
import {
  ED25519_SPKI_PREFIX,
  FINGERPRINT_HINT,
  FINGERPRINT_OF_NOTHING,
  FINGERPRINT_OF_NOTHING_HINT,
  HYBRID_SEPARATOR,
  POST_QUANTUM_FINGERPRINT_LENGTH,
  PUBLIC_KEY_FINGERPRINT_DESCRIPTION,
  X25519_SPKI_PREFIX,
  isPostQuantumFingerprint,
  isPrivateKey,
  publicKeyError,
  publicKeyExcerpt,
  publicKeyHints,
  publicKeyValue,
  splitHybridPublicKey,
} from "../src/signing-key.ts";

// An Ed25519 public key, as Core stores it (base64 SPKI der).
const ED25519 = `${ED25519_SPKI_PREFIX}tLW1qqzwMQfJGAu7hnf8vfl6XwiLv1ngfDcLHeInGHE=`;
const PEM = `-----BEGIN PUBLIC KEY-----\n${ED25519}\n-----END PUBLIC KEY-----\n`;
// A pkcs8 Ed25519 private key (base64 der), what CreateSigningKey returns.
const PRIVATE_DER =
  "MC4CAQAwBQYDK2VwBCIEIHv+2sRufwLq0xJwfKqDxg5jq4Z0dM6K2dG0pdh0PLhj";

test("public key excerpts skip the shared header", () => {
  assert.equal(publicKeyExcerpt(ED25519), "…tLW1qqzwMQfJ…");
  assert.equal(publicKeyExcerpt(ED25519, 4), "…tLW1…");
  // A key of another algorithm keeps its header, and so stands apart.
  assert.equal(
    publicKeyExcerpt(`${X25519_SPKI_PREFIX}abcdefghijklmnop`),
    "MCowBQYDK2Vu…",
  );
  assert.equal(publicKeyExcerpt("short"), "short");
});

test("private keys are told apart from public keys", () => {
  assert.equal(isPrivateKey(PRIVATE_DER), true);
  assert.equal(isPrivateKey("-----BEGIN PRIVATE KEY-----\nx\n-----END"), true);
  assert.equal(isPrivateKey(ED25519), false);
  assert.equal(isPrivateKey(PEM), false);
  assert.equal(isPrivateKey("not base64!"), false);
});

test("a pasted public key is sent as its base64 spki", () => {
  assert.equal(publicKeyValue(ED25519), ED25519);
  assert.equal(publicKeyValue(`  ${ED25519}\n`), ED25519);
  assert.equal(publicKeyValue(PEM), ED25519);
  // A pem whose line breaks were lost.
  assert.equal(publicKeyValue(PEM.replaceAll("\n", " ")), ED25519);
});

test("the form refuses what can't be an Ed25519 public key", () => {
  assert.equal(publicKeyError(""), null);
  assert.equal(publicKeyError(ED25519), null);
  assert.equal(publicKeyError(PEM), null);
  assert.match(publicKeyError(PRIVATE_DER)!, /private key/);
  assert.match(
    publicKeyError("-----BEGIN CERTIFICATE-----")!,
    /PEM PUBLIC KEY/,
  );
  assert.match(
    publicKeyError(`${X25519_SPKI_PREFIX}abcdefghijklmnop`)!,
    /X25519/,
  );
  assert.match(publicKeyError("MCowBQYDK2VwAyEB")!, /Not an Ed25519/);
  assert.match(publicKeyError("hunter2")!, /Not an Ed25519/);
});

test("the hints name the app's key file", () => {
  const hints = publicKeyHints("komodo.key");
  assert.match(hints.privateKey, /openssl pkey -in komodo\.key -pubout/);
  assert.match(hints.x25519, /-out komodo\.key/);
  assert.equal(publicKeyError(PRIVATE_DER, hints), hints.privateKey);
  assert.equal(
    publicKeyError(`${X25519_SPKI_PREFIX}abcdefghijklmnop`, hints),
    hints.x25519,
  );
});

// Real pairs (the Ed25519 one is the example key of RFC 8410), for
// the cases an app's own forms rely on: Cicada kept these in its copy
// of the helpers until it moved to this module.
const RFC_PRIVATE =
  "MC4CAQAwBQYDK2VwBCIEINTuctv5E1hK1bbY8fdp+K06/nwoy/HU++CXqI9EdVhC";
const RFC_PUBLIC =
  "MCowBQYDK2VwAyEAGb9ECWmEzf6FQbrBZ9w7lshQhqowtrbLDFw4rXAxZuE=";
const RFC_PRIVATE_PEM = `-----BEGIN PRIVATE KEY-----\n${RFC_PRIVATE}\n-----END PRIVATE KEY-----`;
const RFC_PUBLIC_PEM = `-----BEGIN PUBLIC KEY-----\n${RFC_PUBLIC}\n-----END PUBLIC KEY-----\n`;
const X25519_PRIVATE =
  "MC4CAQAwBQYDK2VuBCIEIP8bd52uKstjL1QZat+i5Y/aABuKKexAWH2sPRlzXvsA";
const X25519_PUBLIC =
  "MCowBQYDK2VuAyEAwRo9XrP09PWCyhRx4XU6CTS25fUbwYrhYRDHVidVOnw=";
const X25519_PUBLIC_PEM = `-----BEGIN PUBLIC KEY-----\n${X25519_PUBLIC}\n-----END PUBLIC KEY-----\n`;

test("excerpts of real keys", () => {
  assert.equal(publicKeyExcerpt(RFC_PUBLIC), "…Gb9ECWmEzf6F…");
  assert.equal(publicKeyExcerpt("abcdefghijklmnop"), "abcdefghijkl…");
  assert.equal(publicKeyExcerpt(X25519_PUBLIC), "MCowBQYDK2Vu…");
});

test("a private key is known in base64 and PEM, of either algorithm", () => {
  assert.equal(isPrivateKey(RFC_PRIVATE), true);
  assert.equal(isPrivateKey(` ${RFC_PRIVATE}\n`), true);
  assert.equal(isPrivateKey(RFC_PRIVATE_PEM), true);
  assert.equal(isPrivateKey(X25519_PRIVATE), true);
  assert.equal(
    isPrivateKey("-----BEGIN ENCRYPTED PRIVATE KEY-----\nAAAA\n-----END"),
    true,
  );
  assert.equal(isPrivateKey(RFC_PUBLIC), false);
  assert.equal(isPrivateKey(RFC_PUBLIC_PEM), false);
  assert.equal(isPrivateKey(X25519_PUBLIC), false);
  assert.equal(isPrivateKey(""), false);
});

test("the value sent is the base64 spki, whatever surrounds it", () => {
  assert.equal(publicKeyValue(RFC_PUBLIC_PEM), RFC_PUBLIC);
  assert.equal(publicKeyValue(`\n${RFC_PUBLIC_PEM}\n`), RFC_PUBLIC);
  assert.equal(publicKeyValue(""), "");
});

test("the form lets an Ed25519 public key through, and an empty value", () => {
  assert.equal(publicKeyError("  \n"), null);
  assert.equal(publicKeyError(RFC_PUBLIC), null);
  assert.equal(publicKeyError(` ${RFC_PUBLIC} `), null);
  assert.equal(publicKeyError(RFC_PUBLIC_PEM), null);
});

test("the form refuses a private key in every form", () => {
  for (const key of [RFC_PRIVATE, RFC_PRIVATE_PEM, X25519_PRIVATE]) {
    assert.match(publicKeyError(key)!, /^This is a private key/);
  }
});

test("the form tells an X25519 public key in every form", () => {
  const message = /^This is an X25519 key: signing keys are Ed25519 keys/;
  assert.match(publicKeyError(X25519_PUBLIC)!, message);
  assert.match(publicKeyError(` ${X25519_PUBLIC}\n`)!, message);
  assert.match(publicKeyError(X25519_PUBLIC_PEM)!, message);
  // A PEM whose line breaks were lost on paste.
  assert.match(publicKeyError(X25519_PUBLIC_PEM.replace(/\n/g, ""))!, message);
});

test("the form refuses a PEM of another key, and what is no key", () => {
  const rsa =
    "-----BEGIN PUBLIC KEY-----\nMFwwDQYJKoZIhvcNAQEBBQADSwAwSAJBAK\n-----END PUBLIC KEY-----";
  assert.match(publicKeyError(rsa)!, /^Not an Ed25519 public key/);
  assert.match(
    publicKeyError("-----BEGIN PUBLIC KEY-----")!,
    /^Not an Ed25519 public key/,
  );
  // 60 characters which are no key.
  assert.match(publicKeyError("a".repeat(60))!, /^Not an Ed25519 public key/);
  assert.equal(
    publicKeyError("-----BEGIN CERTIFICATE-----\nAAAA\n-----END"),
    "Expected a PEM PUBLIC KEY",
  );
});

// The fingerprint of the post-quantum (ML-DSA-65) key of the RFC 8410
// key, as mogh_pki derives it (crates/pki/README.md), and the public
// key followed by it, as the client holding the private key prints it.
const RFC_FINGERPRINT = "LGZTg0UHCkNViPgfYef7dxuKnwTCAN2hye+H65uG+LM=";
const RFC_HYBRID = `${RFC_PUBLIC}.${RFC_FINGERPRINT}`;

test("a public key with the fingerprint of its post-quantum key splits as the server splits it", () => {
  assert.equal(RFC_HYBRID.length, 105);
  assert.deepEqual(splitHybridPublicKey(RFC_HYBRID), {
    publicKey: RFC_PUBLIC,
    fingerprint: RFC_FINGERPRINT,
  });
  assert.deepEqual(splitHybridPublicKey(` ${RFC_PUBLIC}\n`), {
    publicKey: RFC_PUBLIC,
    fingerprint: undefined,
  });
  // At the last ".", a PEM's too.
  assert.deepEqual(
    splitHybridPublicKey(`${RFC_PUBLIC_PEM}.${RFC_FINGERPRINT}`),
    {
      publicKey: RFC_PUBLIC_PEM.trim(),
      fingerprint: RFC_FINGERPRINT,
    },
  );
  assert.deepEqual(splitHybridPublicKey("a.b.c"), {
    publicKey: "a.b",
    fingerprint: "c",
  });
});

test("a fingerprint is 32 bytes of canonical base64", () => {
  assert.equal(POST_QUANTUM_FINGERPRINT_LENGTH, 44);
  assert.equal(isPostQuantumFingerprint(RFC_FINGERPRINT), true);
  for (const fingerprint of [
    "",
    RFC_FINGERPRINT.slice(0, 43),
    `${RFC_FINGERPRINT}=`,
    // 33 bytes, 31 bytes.
    "LGZTg0UHCkNViPgfYef7dxuKnwTCAN2hye+H65uG+LMA",
    "LGZTg0UHCkNViPgfYef7dxuKnwTCAN2hye+H65uG+L==",
    // base64url, which the server doesn't take.
    "LGZTg0UHCkNViPgfYef7dxuKnwTCAN2hye-H65uG_LM=",
    // The padding bits of the last character aren't 0.
    "LGZTg0UHCkNViPgfYef7dxuKnwTCAN2hye+H65uG+LN=",
    " LGZTg0UHCkNViPgfYef7dxuKnwTCAN2hye+H65uG+LM",
    RFC_PUBLIC,
  ]) {
    assert.equal(isPostQuantumFingerprint(fingerprint), false, fingerprint);
  }
});

test("a public key with its fingerprint is sent as base64 spki, the fingerprint after it", () => {
  assert.equal(publicKeyValue(RFC_HYBRID), RFC_HYBRID);
  assert.equal(publicKeyValue(`  ${RFC_HYBRID}\n`), RFC_HYBRID);
  assert.equal(
    publicKeyValue(`${RFC_PUBLIC_PEM}.${RFC_FINGERPRINT}`),
    RFC_HYBRID,
  );
  assert.equal(
    publicKeyValue(
      `${RFC_PUBLIC_PEM.replaceAll("\n", " ")}.${RFC_FINGERPRINT}`,
    ),
    RFC_HYBRID,
  );
  assert.equal(
    publicKeyValue(`${RFC_PUBLIC} . ${RFC_FINGERPRINT}`),
    RFC_HYBRID,
  );
});

test("the form takes a public key with its fingerprint, and refuses a malformed one", () => {
  assert.equal(publicKeyError(RFC_HYBRID), null);
  assert.equal(publicKeyError(`${RFC_PUBLIC_PEM}.${RFC_FINGERPRINT}`), null);
  for (const value of [
    `${RFC_PUBLIC}.`,
    `${RFC_PUBLIC}.${RFC_FINGERPRINT.slice(1)}`,
    `${RFC_PUBLIC}.LGZTg0UHCkNViPgfYef7dxuKnwTCAN2hye+H65uG+LN=`,
    `${RFC_PUBLIC}.${RFC_PUBLIC}`,
  ]) {
    const error = publicKeyError(value)!;
    assert.match(error, /fingerprint of its post-quantum key: 44 characters/);
    // It says where the fingerprint comes from.
    assert.match(error, /client holding the private key/);
  }
  // An app's own hint.
  assert.equal(
    publicKeyError(`${RFC_PUBLIC}.x`, {
      ...publicKeyHints("komodo.key"),
      fingerprint: "km prints it",
    }),
    "km prints it",
  );
  // Hints made before the fingerprint, without one.
  assert.match(
    publicKeyError(`${RFC_PUBLIC}.x`, { privateKey: "p", x25519: "x" })!,
    /client holding the private key/,
  );
  // Still refused for what the public key is.
  assert.match(
    publicKeyError(`${RFC_PRIVATE}.${RFC_FINGERPRINT}`)!,
    /^This is a private key/,
  );
  assert.match(
    publicKeyError(`${RFC_PRIVATE_PEM}.${RFC_FINGERPRINT}`)!,
    /^This is a private key/,
  );
  assert.match(
    publicKeyError(`${X25519_PUBLIC}.${RFC_FINGERPRINT}`)!,
    /^This is an X25519 key/,
  );
  assert.match(
    publicKeyError(`.${RFC_FINGERPRINT}`)!,
    /^Not an Ed25519 public key/,
  );
  assert.match(
    publicKeyError(`${RFC_PUBLIC}.x.${RFC_FINGERPRINT}`)!,
    /^Not an Ed25519 public key/,
  );
});

test("the SHA-256 of nothing is refused, saying what printed it", async () => {
  // What `openssl dgst -sha256 -binary | base64` prints for no input:
  // the recipe's output where the ML-DSA-65 step failed.
  const { createHash } = await import("node:crypto");
  assert.equal(
    createHash("sha256").update("").digest("base64"),
    FINGERPRINT_OF_NOTHING,
  );
  assert.equal(isPostQuantumFingerprint(FINGERPRINT_OF_NOTHING), false);
  const value = `${RFC_PUBLIC}.${FINGERPRINT_OF_NOTHING}`;
  assert.equal(publicKeyError(value), FINGERPRINT_OF_NOTHING_HINT);
  // Whatever the app's hint for a malformed one.
  assert.equal(
    publicKeyError(value, { ...publicKeyHints("x.key"), fingerprint: "f" }),
    FINGERPRINT_OF_NOTHING_HINT,
  );
  assert.match(FINGERPRINT_OF_NOTHING_HINT, /SHA-256 of nothing/);
  assert.match(
    FINGERPRINT_OF_NOTHING_HINT,
    /OpenSSL has ML-DSA-65 from version 3\.5/,
  );
  // A private key in its place is still told first.
  assert.match(
    publicKeyError(`${RFC_PRIVATE}.${FINGERPRINT_OF_NOTHING}`)!,
    /^This is a private key/,
  );
});

test("the excerpt of a key with its fingerprint is of the public key", () => {
  assert.equal(publicKeyExcerpt(RFC_HYBRID), "…Gb9ECWmEzf6F…");
  assert.equal(publicKeyExcerpt(RFC_HYBRID), publicKeyExcerpt(RFC_PUBLIC));
});

test("the hints say where a fingerprint comes from", () => {
  const hints = publicKeyHints("komodo.key");
  assert.equal(hints.fingerprint, FINGERPRINT_HINT);
  assert.match(FINGERPRINT_HINT, /derived from the private key/);
});

test("the hints offer the public key alone only where the server takes it", () => {
  // A server which requires post-quantum signatures refuses a key
  // without its post-quantum key, and the form doesn't know the setting.
  assert.match(
    FINGERPRINT_HINT,
    /, or the public key alone if the server does not require post-quantum signatures$/,
  );
  assert.match(
    FINGERPRINT_OF_NOTHING_HINT,
    /, or paste the public key alone if the server does not require post-quantum signatures$/,
  );
});

test("the description of a public key field shows the form with a fingerprint", () => {
  assert.ok(
    PUBLIC_KEY_FINGERPRINT_DESCRIPTION.includes(
      `<public key>${HYBRID_SEPARATOR}<fingerprint>`,
    ),
  );
  // Never what the server takes of the key's requests: that depends on a
  // setting of the server which the form doesn't know.
  assert.doesNotMatch(PUBLIC_KEY_FINGERPRINT_DESCRIPTION, /request/i);
});
