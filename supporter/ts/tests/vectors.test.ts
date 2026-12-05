// The vectors the Rust crate runs too (`supporter/test_vectors.json`,
// see its description, and `shared_vectors` in supporter/rs/src/tests.rs):
// the two decoders and checks give the same verdict, and the same
// reason, on the same input.

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  CborError,
  ML_DSA_65_SPKI_PREFIX,
  base64Decode,
  base64urlDecode,
  brandingProblem,
  checkRootKeys,
  decodeCbor,
  hex,
  isWeakPostQuantumKey,
  normalizeBranding,
  rootKeyDer,
  rootKeyId,
  rootKeyIsPostQuantum,
  type CborValue,
} from "../src/index.ts";
import { verifyMlDsa65 } from "../src/crypto.ts";
import { hexToBytes } from "./fixture.ts";

type Entry = Record<string, unknown>;

const vectors: Record<string, Entry[]> = JSON.parse(
  readFileSync(
    path.join(path.dirname(fileURLToPath(import.meta.url)), "../../test_vectors.json"),
    "utf8",
  ),
);

function entries(name: string): Entry[] {
  const list = vectors[name];
  assert.ok(Array.isArray(list) && list.length > 0, `no ${name} vectors`);
  return list;
}

/** The expected error of an entry, `undefined` for one which passes. */
function expectedError(entry: Entry, okField: string): string | undefined {
  assert.notEqual("error" in entry, okField in entry, `${JSON.stringify(entry)} needs either \`error\` or \`${okField}\``);
  return entry.error as string | undefined;
}

/** A decoded value as the vectors write it. */
function toJson(value: CborValue): unknown {
  if (typeof value === "number" || typeof value === "bigint") return { int: String(value) };
  if (typeof value === "string") return { text: value };
  if (value instanceof Uint8Array) return { bytes: hex(value) };
  if (Array.isArray(value)) return { array: value.map(toJson) };
  if (value instanceof Map) return { map: [...value].map(([k, v]) => [toJson(k), toJson(v)]) };
  return value;
}

test("cbor", () => {
  for (const entry of entries("cbor")) {
    const bytes = hexToBytes(entry.hex as string);
    const error = expectedError(entry, "value");
    if (error === undefined) {
      assert.deepEqual(toJson(decodeCbor(bytes)), entry.value, JSON.stringify(entry));
    } else {
      assert.throws(
        () => decodeCbor(bytes),
        (e: unknown) => e instanceof CborError && e.message === error,
        JSON.stringify(entry),
      );
    }
  }
});

test("base64 and base64url", () => {
  for (const [name, decode] of [
    ["base64", base64Decode],
    ["base64url", base64urlDecode],
  ] as const) {
    for (const entry of entries(name)) {
      const text = entry.text as string;
      if (expectedError(entry, "hex") === undefined) {
        assert.equal(hex(decode(text)), entry.hex, `${name} ${JSON.stringify(entry)}`);
      } else {
        assert.throws(() => decode(text), `${name} ${JSON.stringify(entry)}`);
      }
    }
  }
});

test("root keys", async () => {
  // With the page's WebCrypto, and with the JavaScript SHA-256 a page
  // without it gets (`null`).
  for (const subtle of [undefined, null]) {
    for (const entry of entries("root_keys")) {
      const error = expectedError(entry, "id");
      if (error === undefined) {
        assert.equal(await rootKeyId(entry.key as string, subtle), entry.id, JSON.stringify(entry));
        // Whether the entry gives the ML-DSA-65 key too.
        assert.equal(
          rootKeyIsPostQuantum(entry.key as string),
          entry.post_quantum ?? false,
          JSON.stringify(entry),
        );
      } else {
        await assert.rejects(
          rootKeyId(entry.key as string, subtle),
          (e: unknown) => e instanceof Error && e.message === error,
          JSON.stringify(entry),
        );
        assert.throws(
          () => rootKeyIsPostQuantum(entry.key as string),
          (e: unknown) => e instanceof Error && e.message === error,
          JSON.stringify(entry),
        );
      }
    }
  }
});

// The check of the list an app hardcodes: the Rust crate's
// `check_root_keys` passes and refuses the same lists.
test("root key lists", async () => {
  for (const subtle of [undefined, null]) {
    for (const entry of entries("root_key_lists")) {
      const keys = entry.keys as string[];
      const error = expectedError(entry, "ids");
      if (error === undefined) {
        assert.deepEqual(await checkRootKeys(keys, subtle), entry.ids, JSON.stringify(entry));
      } else {
        await assert.rejects(
          checkRootKeys(keys, subtle),
          (e: unknown) => e instanceof Error && e.message === error,
          JSON.stringify(entry),
        );
      }
    }
  }
});

test("branding icons and links", () => {
  for (const [name, field] of [
    ["icons", "icon"],
    ["links", "link"],
  ] as const) {
    for (const entry of entries(name)) {
      const branding = {
        replace_home: false,
        hide_name: false,
        uppercase_name: false,
        [field]: entry[field] as string,
      };
      const error = expectedError(entry, "kept");
      assert.equal(brandingProblem(branding), error ?? null, JSON.stringify(entry));
      if (error === undefined) {
        assert.equal(normalizeBranding(branding)[field] ?? null, entry.kept, JSON.stringify(entry));
      }
    }
  }
});

test("ML-DSA-65 signatures of other implementations", () => {
  for (const entry of entries("ml_dsa_65")) {
    const publicKey = base64urlDecode(entry.public_key as string);
    const signatures = entry.signatures as Entry[];
    assert.ok(signatures.length > 0);
    for (const signed of signatures) {
      const why = signed.why as string;
      const message = hexToBytes(signed.message_hex as string);
      const signature = base64urlDecode(signed.signature as string);
      assert.equal(verifyMlDsa65(publicKey, signature, message), true, why);

      // Nothing near it verifies: another message,
      assert.equal(
        verifyMlDsa65(publicKey, signature, Uint8Array.of(...message, 0)),
        false,
        why,
      );
      assert.equal(verifyMlDsa65(publicKey, signature, new Uint8Array()), false, why);
      // a signature changed by one bit, shortened, lengthened, empty,
      for (const at of [0, 100, signature.length - 1]) {
        const changed = signature.slice();
        changed[at] ^= 1;
        assert.equal(verifyMlDsa65(publicKey, changed, message), false, `${why} ${at}`);
      }
      assert.equal(verifyMlDsa65(publicKey, signature.slice(0, -1), message), false, why);
      assert.equal(
        verifyMlDsa65(publicKey, Uint8Array.of(...signature, 0), message),
        false,
        why,
      );
      assert.equal(verifyMlDsa65(publicKey, new Uint8Array(), message), false, why);
      // or a key changed by one bit, or shortened.
      const changedKey = publicKey.slice();
      changedKey[1000] ^= 1;
      assert.equal(verifyMlDsa65(changedKey, signature, message), false, why);
      assert.equal(verifyMlDsa65(publicKey.slice(0, -1), signature, message), false, why);
    }
  }
});

// Why a root key's ML-DSA-65 key is checked: under these, the algorithm
// itself verifies a signature anyone writes.
test("ML-DSA-65 keys anyone signs under", () => {
  const [ed25519] = (entries("hybrid_fixture")[0].hybrid_root as string).split(".");
  for (const entry of entries("ml_dsa_65_weak_keys")) {
    const why = entry.why as string;
    const publicKey = base64urlDecode(entry.public_key as string);
    const message = hexToBytes(entry.message_hex as string);
    // The signature anyone writes: the challenge, `z` = 0 (each
    // coefficient written as 2^19 less it, 20 bits) and no hints.
    const signature = Uint8Array.of(
      ...hexToBytes(entry.challenge_hex as string),
      ...Array.from({ length: 640 }, () => [0, 0, 0x08, 0, 0x80]).flat(),
      ...new Uint8Array(61),
    );
    // If this fails, the ML-DSA-65 implementation refuses the key or
    // the signature itself now, and the entry can go.
    assert.equal(verifyMlDsa65(publicKey, signature, message), true, why);
    // As the ML-DSA-65 key of a root, it is refused.
    assert.equal(isWeakPostQuantumKey(publicKey), true, why);
    const spki = Buffer.concat([Buffer.from(ML_DSA_65_SPKI_PREFIX), publicKey]);
    assert.throws(
      () => rootKeyDer(`${ed25519}.${spki.toString("base64")}`),
      {
        message:
          "The post-quantum key of the root key is no generated ML-DSA-65 key: anyone signs under it",
      },
      why,
    );
  }
});
