// Keys with a post-quantum signature, and root keys given with their
// ML-DSA-65 key. The fixture is the Rust crate's (`fixture::HYBRID_KEY`
// and the answer of a server for it, in `supporter/test_vectors.json`):
// signed there with aws-lc, verified here. The other keys are signed
// here, with `@noble/ed25519` and `@noble/post-quantum`, the way the
// Rust crate's `issue_key` and `SupporterKey::respond` do.

import { test, describe } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import * as ed from "@noble/ed25519";
import { hkdf } from "@noble/hashes/hkdf.js";
import { sha256, sha512 } from "@noble/hashes/sha2.js";
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";
import {
  ML_DSA_65_PUBLIC_KEY_BYTES,
  ML_DSA_65_SIGNATURE_BYTES,
  verifyMlDsa65,
} from "../src/crypto.ts";
import {
  FIXTURE_ROOT_POST_QUANTUM_KEY_SHA256,
  FORMAT_VERSION,
  HYBRID_FORMAT_VERSION,
  ML_DSA_65_SPKI_PREFIX,
  base64Decode,
  base64urlDecode,
  base64urlEncode,
  checkRootKeys,
  checkSupporterKey,
  concatBytes,
  SupporterKeyError,
  findRoot,
  findRootKey,
  isWeakPostQuantumKey,
  lookUpRoot,
  readRootKey,
  rootKeyDer,
  rootKeyId,
  rootKeyIsPostQuantum,
  utf8,
  verifySupporterKey,
  type SignedSupporterKey,
} from "../src/index.ts";
import * as fixture from "./fixture.ts";

interface HybridFixture {
  app: string;
  root: string;
  hybrid_root: string;
  key: string;
  payload_hex: string;
  nonce: string;
  response: Required<SignedSupporterKey>;
}

const HYBRID: HybridFixture = JSON.parse(
  readFileSync(
    path.join(path.dirname(fileURLToPath(import.meta.url)), "../../test_vectors.json"),
    "utf8",
  ),
).hybrid_fixture[0];

/** The test root given as its Ed25519 key alone, and with its ML-DSA-65 key. */
const ROOT = HYBRID.root;
const HYBRID_ROOT = HYBRID.hybrid_root;
const RESPONSE = HYBRID.response;

const SUPPORTER = { ...fixture.SUPPORTER, version: 2 };

const OPTIONS = {
  app: fixture.APP,
  releaseDate: "2026-11-01",
  nonce: fixture.NONCE_BYTES,
  response: RESPONSE as SignedSupporterKey,
  rootKeys: [HYBRID_ROOT],
  revoked: [] as string[],
};

type Options = Partial<typeof OPTIONS> & {
  response?: unknown;
  subtle?: SubtleCrypto | null;
};

/** Runs `checkSupporterKey` and returns the reason it refused with. */
async function reason(options: Options) {
  try {
    await checkSupporterKey({ ...OPTIONS, ...options } as never);
  } catch (e) {
    assert.ok(e instanceof Error, String(e));
    return `${e.name}: ${e.message}`;
  }
  assert.fail("The key verified");
}

/** A response with one byte of one field changed. */
function withByte(
  response: SignedSupporterKey,
  name: keyof SignedSupporterKey,
  at: number,
): SignedSupporterKey {
  const bytes = base64urlDecode(response[name]!);
  bytes[at < 0 ? bytes.length + at : at] ^= 1;
  return { ...response, [name]: base64urlEncode(bytes) };
}

/** A response without some of its fields. */
function without(
  response: SignedSupporterKey,
  ...names: (keyof SignedSupporterKey)[]
): SignedSupporterKey {
  const copy: Record<string, unknown> = { ...response };
  for (const name of names) delete copy[name];
  return copy as never;
}

const POST_QUANTUM_FIELDS = [
  "payload_sig_post_quantum",
  "instance_public_key_post_quantum",
  "nonce_sig_post_quantum",
] as const;

// Signing, as the platform (the root) and a server (the instance key)
// do: only the tests sign.

ed.hashes.sha512 ??= sha512;

/** The seed of the test root: 32 bytes of `0x07`. */
const ROOT_SEED = new Uint8Array(32).fill(7);

/** The instance private key of the fixture keys. */
const INSTANCE_SEED = base64urlDecode(HYBRID.key.split(".")[2]);

/**
 * The ML-DSA-65 key of an Ed25519 seed, as mogh_pki derives the one of
 * a signing key: HKDF-SHA256 of the seed, no salt, the info below, 32
 * bytes, which are the seed of the key (FIPS 204 KeyGen).
 */
function mlDsaOf(seed: Uint8Array) {
  return ml_dsa65.keygen(
    hkdf(sha256, seed, undefined, utf8("mogh_pki ML-DSA-65 seed v1"), 32),
  );
}

/** The payload of the fixture keys with another format version. */
function payloadWithVersion(version: number): Uint8Array<ArrayBuffer> {
  const payload = new Uint8Array(fixture.hexToBytes(fixture.PAYLOAD_HEX));
  // `a8` the map, `61 76` the key `v`, then its value.
  assert.deepEqual([...payload.subarray(0, 4)], [0xa8, 0x61, 0x76, 0x01]);
  payload[3] = version;
  return payload;
}

interface Minted {
  payload: Uint8Array;
  app?: string;
  nonce?: Uint8Array;
  instanceSeed?: Uint8Array;
}

function nonceMessage({ payload, app = fixture.APP, nonce = fixture.NONCE_BYTES }: Minted) {
  return concatBytes(utf8(`${app}-supporter-v1`), nonce, sha256(payload));
}

/** The answer of a server for a key signed with Ed25519 alone. */
function mintClassical(minted: Minted): SignedSupporterKey {
  const { payload, instanceSeed = INSTANCE_SEED } = minted;
  const instancePublicKey = ed.getPublicKey(instanceSeed);
  return {
    payload: base64urlEncode(payload),
    payload_sig: base64urlEncode(
      ed.sign(concatBytes(payload, instancePublicKey), ROOT_SEED),
    ),
    instance_public_key: base64urlEncode(instancePublicKey),
    nonce_sig: base64urlEncode(ed.sign(nonceMessage(minted), instanceSeed)),
  };
}

/** The answer of a server for a key with a post-quantum signature. */
function mintHybrid(minted: Minted): Required<SignedSupporterKey> {
  const { payload, instanceSeed = INSTANCE_SEED } = minted;
  const instancePublicKey = ed.getPublicKey(instanceSeed);
  const instance = mlDsaOf(instanceSeed);
  const signed = concatBytes(
    payload,
    instancePublicKey,
    sha256(concatBytes(new Uint8Array(ML_DSA_65_SPKI_PREFIX), instance.publicKey)),
  );
  const message = nonceMessage(minted);
  return {
    payload: base64urlEncode(payload),
    payload_sig: base64urlEncode(ed.sign(signed, ROOT_SEED)),
    instance_public_key: base64urlEncode(instancePublicKey),
    nonce_sig: base64urlEncode(ed.sign(message, instanceSeed)),
    payload_sig_post_quantum: base64urlEncode(
      ml_dsa65.sign(signed, mlDsaOf(ROOT_SEED).secretKey),
    ),
    instance_public_key_post_quantum: base64urlEncode(instance.publicKey),
    nonce_sig_post_quantum: base64urlEncode(
      ml_dsa65.sign(message, instance.secretKey),
    ),
  };
}

test("the fixture is the one of the Rust crate", () => {
  assert.equal(HYBRID.app, fixture.APP);
  assert.equal(ROOT, fixture.ROOT_SPKI);
  assert.equal(HYBRID.nonce, fixture.NONCE);
  assert.equal(HYBRID_ROOT.length, 60 + 1 + 2632);
  assert.ok(HYBRID_ROOT.startsWith(`${ROOT}.`));
  // The key: its payload and signatures are the ones of the answer.
  const [payload, payloadSig, , payloadSigPostQuantum, ...rest] = HYBRID.key.split(".");
  assert.deepEqual(rest, []);
  assert.equal(payload, RESPONSE.payload);
  assert.equal(payloadSig, RESPONSE.payload_sig);
  assert.equal(payloadSigPostQuantum, RESPONSE.payload_sig_post_quantum);
  assert.deepEqual(base64urlDecode(payload), payloadWithVersion(2));
  // The same instance key as the key without a post-quantum signature.
  assert.equal(RESPONSE.instance_public_key, fixture.RESPONSE.instance_public_key);
  assert.equal(base64urlDecode(RESPONSE.payload_sig_post_quantum).length, 3309);
  assert.equal(base64urlDecode(RESPONSE.instance_public_key_post_quantum).length, 1952);
  assert.equal(base64urlDecode(RESPONSE.nonce_sig_post_quantum).length, 3309);
});

test("the ML-DSA-65 keys are derived as mogh_pki derives them", () => {
  // The test root's, in the entry the Rust crate made
  // (`hybrid_root_key_of_seed`), and the instance key's, which the
  // Rust crate derived from the key (`SupporterKey::parse`): the same
  // keys come out of HKDF and `@noble/post-quantum` here.
  assert.deepEqual(
    readRootKey(HYBRID_ROOT).postQuantum,
    new Uint8Array(mlDsaOf(ROOT_SEED).publicKey),
  );
  assert.deepEqual(
    base64urlDecode(RESPONSE.instance_public_key_post_quantum),
    new Uint8Array(mlDsaOf(INSTANCE_SEED).publicKey),
  );
  // And the Ed25519 ones.
  assert.deepEqual(
    rootKeyDer(ROOT).subarray(12),
    new Uint8Array(ed.getPublicKey(ROOT_SEED)),
  );
});

test("ML-DSA-65 signatures are verified in JavaScript", () => {
  const publicKey = readRootKey(HYBRID_ROOT).postQuantum!;
  const signature = base64urlDecode(RESPONSE.payload_sig_post_quantum);
  const message = concatBytes(
    base64urlDecode(RESPONSE.payload),
    base64urlDecode(RESPONSE.instance_public_key),
    sha256(
      concatBytes(
        new Uint8Array(ML_DSA_65_SPKI_PREFIX),
        base64urlDecode(RESPONSE.instance_public_key_post_quantum),
      ),
    ),
  );
  assert.equal(ML_DSA_65_PUBLIC_KEY_BYTES, 1952);
  assert.equal(ML_DSA_65_SIGNATURE_BYTES, 3309);
  assert.equal(verifyMlDsa65(publicKey, signature, message), true);
  // Another message, key or signature, and input of another length.
  assert.equal(verifyMlDsa65(publicKey, signature, message.subarray(1)), false);
  assert.equal(verifyMlDsa65(publicKey, signature, new Uint8Array(0)), false);
  const other = base64urlDecode(RESPONSE.instance_public_key_post_quantum);
  assert.equal(verifyMlDsa65(other, signature, message), false);
  for (const at of [0, 1654, 3308]) {
    const changed = signature.slice();
    changed[at] ^= 1;
    assert.equal(verifyMlDsa65(publicKey, changed, message), false, `byte ${at}`);
  }
  assert.equal(verifyMlDsa65(publicKey.subarray(1), signature, message), false);
  assert.equal(verifyMlDsa65(publicKey, signature.subarray(1), message), false);
  assert.equal(verifyMlDsa65(new Uint8Array(0), new Uint8Array(0), message), false);
  assert.equal(verifyMlDsa65(new Uint8Array(1952), new Uint8Array(3309), message), false);
});

/**
 * Every verdict with each of the two Ed25519 implementations, as
 * `verify.test.ts` runs them: the page's WebCrypto, and JavaScript
 * (`subtle: null`, a page without WebCrypto). The ML-DSA-65 signatures
 * are verified in JavaScript both times.
 */
for (const [implementation, subtle] of [
  ["WebCrypto", undefined],
  ["JavaScript", null],
] as const) {
  const refused = (options: Options) => reason({ subtle, ...options });
  const check = (options: Options) =>
    checkSupporterKey({ ...OPTIONS, subtle, ...options } as never);

  describe(`a key with a post-quantum signature (${implementation})`, () => {
    test("shows the badge under its root given either way", async () => {
      // With the root's ML-DSA-65 key: both signatures of the root and
      // of the instance key. Without it: the Ed25519 ones, by a build
      // which does not know the ML-DSA-65 key of the root.
      for (const rootKeys of [[HYBRID_ROOT], [ROOT]]) {
        assert.deepEqual(await check({ rootKeys }), SUPPORTER);
      }
      assert.equal(SUPPORTER.version, HYBRID_FORMAT_VERSION);
      assert.deepEqual(
        await verifySupporterKey({ ...OPTIONS, subtle }),
        SUPPORTER,
      );
    });

    test("is all a root key given with its ML-DSA-65 key takes", async () => {
      // The key signed with Ed25519 alone: under the root given so.
      const classical = { response: fixture.RESPONSE };
      assert.equal(
        (await check({ ...classical, rootKeys: [ROOT] })).version,
        FORMAT_VERSION,
      );
      assert.equal(
        await refused(classical),
        "SupporterKeyError: The key has no post-quantum signature, which the root key fe812c12f3ab4ce6 requires here",
      );
      // A root key listed both ways: the entry with the ML-DSA-65 key
      // counts, in either order.
      for (const rootKeys of [
        [ROOT, HYBRID_ROOT],
        [HYBRID_ROOT, ROOT],
      ]) {
        assert.match(await refused({ ...classical, rootKeys }), /has no post-quantum signature/);
        assert.deepEqual(await check({ rootKeys }), SUPPORTER);
      }
      // `null` fields are fields left out.
      const nulls = {
        ...fixture.RESPONSE,
        payload_sig_post_quantum: null,
        instance_public_key_post_quantum: null,
        nonce_sig_post_quantum: null,
      };
      assert.ok(await check({ response: nulls, rootKeys: [ROOT] }));
      assert.match(await refused({ response: nulls }), /has no post-quantum signature/);
    });

    test("fails for a changed post-quantum root signature", async () => {
      for (const at of [0, 1654, -1]) {
        const response = withByte(RESPONSE, "payload_sig_post_quantum", at);
        assert.equal(
          await refused({ response }),
          "SupporterKeyError: The post-quantum root signature does not verify",
          `byte ${at}`,
        );
        // Where the root is given without its ML-DSA-65 key, that
        // signature can't be checked: the Ed25519 one decides.
        assert.ok(await check({ response, rootKeys: [ROOT] }));
      }
      // A signature of the same root over another message.
      const other = mintHybrid({
        payload: payloadWithVersion(2),
        instanceSeed: new Uint8Array(32).fill(5),
      });
      assert.match(
        await refused({
          response: { ...RESPONSE, payload_sig_post_quantum: other.payload_sig_post_quantum },
        }),
        /post-quantum root signature does not verify/,
      );
      // The right signature, under a root given with another ML-DSA-65
      // key (here the instance key's).
      const swapped = `${ROOT}.${Buffer.concat([
        Buffer.from(ML_DSA_65_SPKI_PREFIX),
        base64urlDecode(RESPONSE.instance_public_key_post_quantum),
      ]).toString("base64")}`;
      assert.equal(await rootKeyId(swapped, subtle), fixture.ROOT_KID);
      assert.match(
        await refused({ rootKeys: [swapped] }),
        /post-quantum root signature does not verify/,
      );
    });

    test("fails for a changed post-quantum nonce signature", async () => {
      for (const at of [0, 1654, -1]) {
        const response = withByte(RESPONSE, "nonce_sig_post_quantum", at);
        assert.equal(
          await refused({ response }),
          "SupporterKeyError: The post-quantum nonce signature does not verify",
          `byte ${at}`,
        );
        assert.ok(await check({ response, rootKeys: [ROOT] }));
      }
      // The root's signature in its place: of another key and message.
      assert.match(
        await refused({
          response: { ...RESPONSE, nonce_sig_post_quantum: RESPONSE.payload_sig_post_quantum },
        }),
        /post-quantum nonce signature does not verify/,
      );
      // Signed by the Ed25519 instance key for this nonce, by the
      // ML-DSA-65 one for another: what someone who found the Ed25519
      // private key, and saw an earlier answer, can send.
      const earlier = mintHybrid({
        payload: payloadWithVersion(2),
        nonce: new Uint8Array(32).fill(2),
      });
      assert.match(
        await refused({
          response: { ...RESPONSE, nonce_sig_post_quantum: earlier.nonce_sig_post_quantum },
        }),
        /post-quantum nonce signature does not verify/,
      );
    });

    test("verifies for its nonce only", async () => {
      const other = new Uint8Array(32).fill(2);
      for (const rootKeys of [[HYBRID_ROOT], [ROOT]]) {
        assert.match(
          await refused({ nonce: other, rootKeys }),
          /The nonce signature does not verify/,
        );
      }
      // The answer for that nonce does.
      const response = mintHybrid({ payload: payloadWithVersion(2), nonce: other });
      assert.deepEqual(await check({ response, nonce: other }), SUPPORTER);
    });

    test("fails when the payload or a key changes", async () => {
      for (const rootKeys of [[HYBRID_ROOT], [ROOT]]) {
        for (const [name, at] of [
          ["payload", 30],
          ["payload_sig", 0],
          ["instance_public_key", 0],
          // The root signs its fingerprint.
          ["instance_public_key_post_quantum", 0],
          ["instance_public_key_post_quantum", -1],
        ] as const) {
          assert.match(
            await refused({ response: withByte(RESPONSE, name, at), rootKeys }),
            /The root signature does not verify|CborError|is not utf8/,
            `${name} ${at}`,
          );
        }
        assert.match(
          await refused({ response: withByte(RESPONSE, "nonce_sig", 0), rootKeys }),
          /The nonce signature does not verify/,
        );
      }
      // Another instance key's answer under this key's root signatures.
      const other = mintHybrid({
        payload: payloadWithVersion(2),
        instanceSeed: new Uint8Array(32).fill(5),
      });
      assert.match(
        await refused({
          response: {
            ...RESPONSE,
            instance_public_key_post_quantum: other.instance_public_key_post_quantum,
            nonce_sig_post_quantum: other.nonce_sig_post_quantum,
          },
        }),
        /The root signature does not verify/,
      );
    });

    test("never verifies as a key without one, nor the other way", async () => {
      for (const rootKeys of [[HYBRID_ROOT], [ROOT]]) {
        // The three fields left out: the Ed25519 signature was made
        // over `P || I2 || F`, not over `P || I2`.
        assert.match(
          await refused({ response: without(RESPONSE, ...POST_QUANTUM_FIELDS), rootKeys }),
          /The root signature does not verify/,
        );
        // And added to the key signed without them.
        const added = {
          ...fixture.RESPONSE,
          payload_sig_post_quantum: RESPONSE.payload_sig_post_quantum,
          instance_public_key_post_quantum: RESPONSE.instance_public_key_post_quantum,
          nonce_sig_post_quantum: RESPONSE.nonce_sig_post_quantum,
        };
        assert.match(
          await refused({ response: added, rootKeys }),
          /The root signature does not verify/,
        );
      }
    });

    test("has all three fields, or none", async () => {
      for (const rootKeys of [[HYBRID_ROOT], [ROOT]]) {
        for (const name of POST_QUANTUM_FIELDS) {
          assert.equal(
            await refused({ response: without(RESPONSE, name), rootKeys }),
            "SupporterKeyError: The response has 2 of the 3 post-quantum fields: a key has all of them, or none",
          );
          const others = POST_QUANTUM_FIELDS.filter((other) => other !== name);
          assert.equal(
            await refused({ response: without(RESPONSE, ...others), rootKeys }),
            "SupporterKeyError: The response has 1 of the 3 post-quantum fields: a key has all of them, or none",
          );
          // Of the right length, as base64url, as text.
          const short = base64urlEncode(base64urlDecode(RESPONSE[name]).subarray(1));
          assert.match(
            await refused({ response: { ...RESPONSE, [name]: short }, rootKeys }),
            new RegExp(`The \`${name}\` of the response is \\d+ bytes, expected (3309|1952)`),
          );
          assert.match(
            await refused({ response: { ...RESPONSE, [name]: `${RESPONSE[name]}=` }, rootKeys }),
            new RegExp(`The \`${name}\` of the response is not base64url`),
          );
          assert.match(
            await refused({ response: { ...RESPONSE, [name]: 7 }, rootKeys }),
            new RegExp(`The \`${name}\` of the response is not text`),
          );
        }
      }
    });

    test("has the format version of its form", async () => {
      // Signed by the root, in each form, with the version of the
      // other form and with one nobody knows.
      for (const version of [2, 3]) {
        assert.equal(
          await refused({
            response: mintClassical({ payload: payloadWithVersion(version) }),
            rootKeys: [ROOT],
          }),
          `SupporterKeyError: The key has the format version ${version}, a key without a post-quantum signature has 1`,
        );
      }
      for (const version of [1, 3]) {
        for (const rootKeys of [[HYBRID_ROOT], [ROOT]]) {
          assert.equal(
            await refused({
              response: mintHybrid({ payload: payloadWithVersion(version) }),
              rootKeys,
            }),
            `SupporterKeyError: The key has the format version ${version}, a key with a post-quantum signature has 2`,
          );
        }
      }
    });

    test("is for its app, its releases, and not revoked, as any key", async () => {
      assert.match(await refused({ app: "cicada" }), /is for `komodo`, this app is `cicada`/);
      assert.match(
        await refused({ releaseDate: "2027-10-01" }),
        /covers releases up to 2027-09-30, this release is 2027-10-01/,
      );
      assert.ok(await check({ releaseDate: "2027-09-30" }));
      assert.match(await refused({ revoked: [fixture.ID] }), /is revoked/);
      assert.match(await refused({ rootKeys: [] }), /No root key with the id fe812c12f3ab4ce6/);
    });

    test("signed in JavaScript verifies like the one signed in Rust", async () => {
      const response = mintHybrid({ payload: payloadWithVersion(2) });
      // The Ed25519 signatures are deterministic: the fixture's.
      assert.equal(response.payload_sig, RESPONSE.payload_sig);
      assert.equal(response.nonce_sig, RESPONSE.nonce_sig);
      assert.equal(
        response.instance_public_key_post_quantum,
        RESPONSE.instance_public_key_post_quantum,
      );
      for (const rootKeys of [[HYBRID_ROOT], [ROOT]]) {
        assert.deepEqual(await check({ response, rootKeys }), SUPPORTER);
      }
    });
  });
}

describe("root keys given with their ML-DSA-65 key", () => {
  /** A root key which is not the fixture's, both ways. */
  const seed = new Uint8Array(32).fill(9);
  const ed25519 = Buffer.concat([
    Buffer.from(rootKeyDer(ROOT).subarray(0, 12)),
    ed.getPublicKey(seed),
  ]).toString("base64");
  const hybrid = `${ed25519}.${Buffer.concat([
    Buffer.from(ML_DSA_65_SPKI_PREFIX),
    mlDsaOf(seed).publicKey,
  ]).toString("base64")}`;

  test("are read as two keys with one id", async () => {
    const root = readRootKey(HYBRID_ROOT);
    assert.deepEqual(root.der, rootKeyDer(ROOT));
    assert.equal(root.postQuantum?.length, 1952);
    assert.deepEqual(
      new Uint8Array(root.postQuantum!),
      new Uint8Array(base64Decode(HYBRID_ROOT.split(".")[1]).subarray(22)),
    );
    assert.equal(readRootKey(ROOT).postQuantum, undefined);
    assert.equal(rootKeyIsPostQuantum(HYBRID_ROOT), true);
    assert.equal(rootKeyIsPostQuantum(ROOT), false);
    for (const subtle of [undefined, null]) {
      assert.equal(await rootKeyId(HYBRID_ROOT, subtle), fixture.ROOT_KID);
      assert.equal(await rootKeyId(` ${HYBRID_ROOT}\n`, subtle), fixture.ROOT_KID);
      assert.equal(await rootKeyId(hybrid, subtle), await rootKeyId(ed25519, subtle));
    }
    assert.throws(() => rootKeyIsPostQuantum(`${ROOT}.AAAA`), {
      message: "The post-quantum key of the root key is not the SPKI DER of an ML-DSA-65 key",
    });
    assert.throws(() => readRootKey(`${ROOT}. AAAA`), {
      message: "The post-quantum key of the root key is not base64",
    });
  });

  test("are found by their id, the entry with the ML-DSA-65 key first", async () => {
    for (const subtle of [undefined, null]) {
      const kid = fixture.ROOT_KID;
      assert.equal((await findRoot([ROOT], kid, subtle))?.postQuantum, undefined);
      for (const rootKeys of [
        [HYBRID_ROOT],
        [ROOT, HYBRID_ROOT],
        [HYBRID_ROOT, ROOT],
        [hybrid, ROOT, HYBRID_ROOT],
      ]) {
        const root = await findRoot(rootKeys, kid, subtle);
        assert.equal(root?.postQuantum?.length, 1952, JSON.stringify(rootKeys.map((key) => key.length)));
        // The Ed25519 key of the entry, as before.
        assert.deepEqual(await findRootKey(rootKeys, kid, subtle), rootKeyDer(ROOT));
      }
      assert.equal(await findRoot([hybrid], kid, subtle), undefined);
    }
  });

  // The root keys are read as a whole: an entry which is no root key
  // fails every key. It may be the one which gives a root with its
  // ML-DSA-65 key, mistyped: passed over, the root given as its
  // Ed25519 key alone next to it would take keys signed with Ed25519
  // alone.
  test("next to an entry which is no root key, no key verifies", async () => {
    const [, postQuantum] = HYBRID_ROOT.split(".");
    const noMlDsaKey =
      "The post-quantum key of the root key is not the SPKI DER of an ML-DSA-65 key";
    const notBase64 = "The root key is not base64";
    const noEd25519Key = "The root key is not the SPKI DER of an Ed25519 key";
    // The entry of the test root with its ML-DSA-65 key, each mistyped
    // another way.
    const mistyped: [string, string][] = [
      // The second half: cut short, not base64, missing.
      [`${ROOT}.AAAA`, noMlDsaKey],
      [`${ROOT}.${postQuantum.slice(0, 2628)}`, noMlDsaKey],
      [`${ROOT}.not base64`, "The post-quantum key of the root key is not base64"],
      [`${ROOT}. ${postQuantum}`, "The post-quantum key of the root key is not base64"],
      [`${ROOT}.`, noMlDsaKey],
      // The separator.
      [`${ROOT} .${postQuantum}`, notBase64],
      [`${ROOT}\n.${postQuantum}`, notBase64],
      [`${ROOT},${postQuantum}`, notBase64],
      [`${ROOT}:${postQuantum}`, notBase64],
      [`${ROOT}${postQuantum}`, noEd25519Key],
      // The first half.
      [`${ROOT.replace(/=+$/, "")}.${postQuantum}`, notBase64],
      [`AAAA.${postQuantum}`, noEd25519Key],
      [
        `-----BEGIN PUBLIC KEY-----\n${ROOT}\n-----END PUBLIC KEY-----.${postQuantum}`,
        notBase64,
      ],
      [`${postQuantum}.${ROOT}`, noEd25519Key],
    ];
    const at = (position: number, reason: string) =>
      `The root key at position ${position} of this build is not valid | ${reason}`;
    for (const subtle of [undefined, null]) {
      const kid = fixture.ROOT_KID;
      const check = (response: SignedSupporterKey, rootKeys: string[]) =>
        checkSupporterKey({ ...OPTIONS, response, rootKeys, subtle });
      for (const [entry, reason] of mistyped) {
        assert.throws(() => readRootKey(entry), { message: reason }, entry.slice(0, 80));
        // Alone, and next to the root given as its Ed25519 key alone
        // or with its ML-DSA-65 key, wherever it stands: no key
        // verifies, whichever signatures it has.
        const lists: [string[], number][] = [
          [[entry], 1],
          [[ROOT, entry], 2],
          [[entry, ROOT], 1],
          [[ROOT, ROOT, entry], 3],
          [[HYBRID_ROOT, entry], 2],
          [[entry, HYBRID_ROOT], 1],
        ];
        for (const [rootKeys, position] of lists) {
          const message = at(position, reason);
          const why = `${entry.slice(0, 80)} at ${position} of ${rootKeys.length}`;
          assert.deepEqual(await lookUpRoot(rootKeys, kid, subtle), { unreadable: message }, why);
          await assert.rejects(findRoot(rootKeys, kid, subtle), { message }, why);
          await assert.rejects(findRootKey(rootKeys, kid, subtle), { message }, why);
          for (const response of [RESPONSE, fixture.RESPONSE]) {
            await assert.rejects(
              check(response, rootKeys),
              (e: unknown) => e instanceof SupporterKeyError && e.message === message,
              why,
            );
            assert.equal(
              await verifySupporterKey({ ...OPTIONS, response, rootKeys, subtle }),
              null,
            );
          }
        }
      }
      // The first such entry gives the reason.
      await assert.rejects(findRoot([ROOT, mistyped[2][0], mistyped[0][0]], kid, subtle), {
        message: at(2, "The post-quantum key of the root key is not base64"),
      });
      // What is no string at all is no root key either.
      await assert.rejects(check(RESPONSE, [HYBRID_ROOT, undefined as never]), {
        message: at(2, "The root key is not a string"),
      });

      // Also the entry of another root: nothing says which root an
      // entry which is no key was meant to be.
      const otherNoKey = `${ed25519}.AAAA`;
      for (const response of [RESPONSE, fixture.RESPONSE]) {
        await assert.rejects(check(response, [HYBRID_ROOT, otherNoKey]), {
          message: at(2, noMlDsaKey),
        });
      }
      // Every entry a root key: as before.
      assert.equal((await check(fixture.RESPONSE, [hybrid, ROOT])).name, fixture.NAME);
      assert.equal((await check(RESPONSE, [HYBRID_ROOT, hybrid])).name, fixture.NAME);
    }
  });

  // An ML-DSA-65 public key is any 1952 bytes to FIPS 204, also ones
  // under which anyone signs. As the post-quantum key of a root, those
  // are refused.
  test("with an ML-DSA-65 key anyone signs under are refused", async () => {
    const real = base64Decode(HYBRID_ROOT.split(".")[1]).subarray(22);
    const entry = (key: Uint8Array) =>
      `${ROOT}.${Buffer.concat([Buffer.from(ML_DSA_65_SPKI_PREFIX), key]).toString("base64")}`;
    const weak =
      "The post-quantum key of the root key is no generated ML-DSA-65 key: anyone signs under it";
    assert.equal(isWeakPostQuantumKey(real), false);
    assert.equal(readRootKey(entry(real)).postQuantum?.length, 1952);

    // The placeholders: zeros, ones, zeros behind a real `rho`, and
    // 512 in every coefficient of `t1` (`00 02 08 20 80`, 4 of them).
    const zeroT1 = real.slice();
    zeroT1.fill(0, 32);
    const all512 = real.slice();
    for (let i = 32; i < all512.length; i += 5) {
      all512.set([0x00, 0x02, 0x08, 0x20, 0x80], i);
    }
    for (const key of [
      new Uint8Array(1952),
      new Uint8Array(1952).fill(0xff),
      zeroT1,
      all512,
    ]) {
      assert.equal(isWeakPostQuantumKey(key), true);
      for (const read of [readRootKey, rootKeyDer, rootKeyIsPostQuantum]) {
        assert.throws(() => read(entry(key)), { message: weak });
      }
      for (const subtle of [undefined, null]) {
        await assert.rejects(rootKeyId(entry(key), subtle), { message: weak });
        await assert.rejects(checkRootKeys([entry(key)], subtle), {
          message: `The root key at position 1 is not valid | ${weak}`,
        });
        // No key verifies under it: not the one the root signed, and
        // not next to the root given as its Ed25519 key alone.
        for (const rootKeys of [[entry(key)], [ROOT, entry(key)]]) {
          for (const response of [RESPONSE, fixture.RESPONSE]) {
            await assert.rejects(
              checkSupporterKey({ ...OPTIONS, response, rootKeys, subtle }),
              {
                message: `The root key at position ${rootKeys.length} of this build is not valid | ${weak}`,
              },
            );
          }
        }
      }
    }

    // `rho` is not looked at: zeroed, the key is still one.
    const zeroRho = real.slice();
    zeroRho.fill(0, 0, 32);
    assert.equal(isWeakPostQuantumKey(zeroRho), false);
    // A part of `t1` zeroed: refused once more than half of its 1536
    // coefficients are near 0, 512 or 1024 (the shared vectors have
    // the exact count). 600 bytes are 480 coefficients, 1200 are 960,
    // and one in 8 of the others is there too.
    const partly = real.slice();
    partly.fill(0, 32, 32 + 600);
    assert.equal(isWeakPostQuantumKey(partly), false);
    assert.equal(readRootKey(entry(partly)).postQuantum?.length, 1952);
    partly.fill(0, 32, 32 + 1200);
    assert.equal(isWeakPostQuantumKey(partly), true);
    assert.throws(() => readRootKey(entry(partly)), { message: weak });
  });

  test("are checked like the others", async () => {
    // The constant names the ML-DSA-65 key of the test root.
    assert.equal(
      Buffer.from(sha256(readRootKey(HYBRID_ROOT).postQuantum!)).toString("hex"),
      FIXTURE_ROOT_POST_QUANTUM_KEY_SHA256,
    );
    for (const subtle of [undefined, null]) {
      const id = await rootKeyId(hybrid, subtle);
      assert.deepEqual(await checkRootKeys([hybrid], subtle), [id]);
      // A root key is listed one way.
      for (const rootKeys of [
        [hybrid, ed25519],
        [ed25519, hybrid],
      ]) {
        await assert.rejects(checkRootKeys(rootKeys, subtle), {
          message: `The root key ${id} is listed twice`,
        });
      }
      // The test root is refused given either way.
      await assert.rejects(checkRootKeys([hybrid, HYBRID_ROOT], subtle), {
        message: /is the test root of the fixture/,
      });
      await assert.rejects(checkRootKeys([`${ed25519}.AAAA`], subtle), {
        message:
          "The root key at position 1 is not valid | The post-quantum key of the root key is not the SPKI DER of an ML-DSA-65 key",
      });
      // The ML-DSA-65 key of the test root is as public as its Ed25519
      // key: behind another root's Ed25519 key it is refused too.
      const spliced = `${ed25519}.${HYBRID_ROOT.split(".")[1]}`;
      assert.equal(await rootKeyId(spliced, subtle), id);
      await assert.rejects(checkRootKeys([spliced], subtle), {
        message: `The post-quantum key of the root key ${id} is the one of the test root of the fixture, which is public: a release never trusts it`,
      });
    }
  });

  // A key names its root, and a root given as its Ed25519 key alone
  // takes keys signed with Ed25519 alone, which a quantum computer
  // signs for any name, whatever the other entries require. So the
  // list of an app gives every root key with its ML-DSA-65 key, or
  // none.
  test("are given so in every entry of a list, or in none", async () => {
    const rfc = "MCowBQYDK2VwAyEAGb9ECWmEzf6FQbrBZ9w7lshQhqowtrbLDFw4rXAxZuE=";
    const y3 = "MCowBQYDK2VwAyEAAwAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
    const onlySome = (without: string[]) =>
      `Only some root keys of the list have a post-quantum key: under the others (${without.join(", ")}) a quantum computer signs supporter keys for the whole app`;
    for (const subtle of [undefined, null]) {
      const id = await rootKeyId(hybrid, subtle);
      const rfcId = await rootKeyId(rfc, subtle);
      const y3Id = await rootKeyId(y3, subtle);
      // Every one with it, or none.
      assert.deepEqual(await checkRootKeys([hybrid], subtle), [id]);
      assert.deepEqual(await checkRootKeys([ed25519, rfc, y3], subtle), [id, rfcId, y3Id]);
      // Only some: the others are named, in the order of the list,
      // wherever the ones with it stand.
      const lists: [string[], string[]][] = [
        [[hybrid, rfc], [rfcId]],
        [[rfc, hybrid], [rfcId]],
        [[y3, hybrid, rfc], [y3Id, rfcId]],
      ];
      for (const [rootKeys, without] of lists) {
        await assert.rejects(checkRootKeys(rootKeys, subtle), { message: onlySome(without) });
      }
      // What is wrong with an entry itself is said first: a root key
      // given both ways is listed twice,
      await assert.rejects(checkRootKeys([hybrid, rfc, ed25519], subtle), {
        message: `The root key ${id} is listed twice`,
      });
      // an entry is no key, wherever it stands,
      await assert.rejects(checkRootKeys([rfc, hybrid, "MCowBQYDK2VwAyEA"], subtle), {
        message:
          "The root key at position 3 is not valid | The root key is not the SPKI DER of an Ed25519 key",
      });
      // or the test root of the fixture.
      await assert.rejects(checkRootKeys([hybrid, ROOT], subtle), {
        message: `The root key ${fixture.ROOT_KID} is the test root of the fixture, which is public: a release never trusts it`,
      });
    }
  });
});
