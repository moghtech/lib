import {
  ML_DSA_65_PUBLIC_KEY_BYTES,
  chooseWebCrypto,
  supporterCrypto,
  type SupporterCrypto,
} from "./crypto.ts";
import { isCanonicalEd25519Key } from "./ed25519.ts";
import { base64Decode, hex } from "./encoding.ts";
import { trimWhitespace } from "./whitespace.ts";

/**
 * The root public keys an app trusts, the keys of mogh.tech which
 * sign its supporter keys: each the Ed25519 public key as base64
 * SPKI DER (60 characters starting `MCowBQYDK2VwAyEA`). The id of a
 * key, the `k` of the payloads it signed, is never declared: it is
 * derived from the key (`rootKeyId`).
 *
 * A root key which signs with a post-quantum key too is given with
 * it: the Ed25519 public key, a `.`, and the ML-DSA-65 public key
 * (FIPS 204) as base64 SPKI DER (2632 characters starting `MIIHsj`).
 * A quantum computer finds the private key of an Ed25519 public key,
 * and a root public key is public: it sits in the source of the app.
 * Given with its ML-DSA-65 key, a root key takes only supporter keys
 * which carry both of its signatures (`checkSupporterKey`). The id is
 * the same either way.
 *
 * Each app has its own, hardcoded in its UI and, the same ones, on
 * its server (the Rust crate's `supporter_root_keys`), which serves
 * a key only when it verifies under them: the browser verifies it
 * again. Rotation adds an entry, and an old entry is removed a few
 * releases later: several may be trusted at once. Either every one is
 * given with its ML-DSA-65 key, or none is: under one given without, a
 * quantum computer signs supporter keys the app takes, whatever the
 * others require. `checkRootKeys` checks a list, for a test of the
 * app, and refuses one which gives only some.
 *
 * The list is read as a whole: an entry which is no root key (a key
 * copied short, a placeholder) makes every supporter key fail, with
 * the reason. Passed over, it would leave what the other entries say,
 * which may be less than the app meant: a root key also listed as its
 * Ed25519 key alone would take keys signed with Ed25519 alone.
 */
export type RootKeys = readonly string[];

/**
 * The id of the test root of the fixture (the tests of this package,
 * `mogh_supporter::fixture` in Rust). Its key is public: a release
 * never trusts it.
 */
export const FIXTURE_ROOT_KEY_ID = "fe812c12f3ab4ce6";

/**
 * The ML-DSA-65 public key of that test root, as the hex of the
 * SHA-256 of its 1952 bytes. As public as its Ed25519 key: a release
 * never trusts it either, behind whichever Ed25519 key.
 */
export const FIXTURE_ROOT_POST_QUANTUM_KEY_SHA256 =
  "184c32a701f7dac90193ca882676abc7f746fe92c1905593cecac190022fcc14";

/**
 * Supporter keys which show no badge anymore: their ids (`i`) as
 * lowercase hyphenated UUIDs.
 */
export const REVOKED: readonly string[] = Object.freeze([]);

/**
 * Between the Ed25519 and the ML-DSA-65 public key of a root key given
 * with both.
 */
export const ROOT_KEY_SEPARATOR = ".";

/**
 * The SPKI DER of an Ed25519 public key is this, then the 32 raw key
 * bytes (RFC 8410).
 */
const ED25519_SPKI_PREFIX = [
  0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
];

/**
 * The SPKI DER of an ML-DSA-65 public key is this, then the 1952 key
 * bytes (RFC 9881: algorithm `2.16.840.1.101.3.4.3.18`, no
 * parameters).
 */
export const ML_DSA_65_SPKI_PREFIX: readonly number[] = Object.freeze([
  0x30, 0x82, 0x07, 0xb2, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01,
  0x65, 0x03, 0x04, 0x03, 0x12, 0x03, 0x82, 0x07, 0xa1, 0x00,
]);

/** A root key, read from the entry of an app (`readRootKey`). */
export interface RootKey {
  /**
   * The SPKI DER of the Ed25519 public key: its 32 raw bytes after a
   * fixed prefix.
   */
  der: Uint8Array<ArrayBuffer>;
  /**
   * The ML-DSA-65 public key the entry gives with it: its 1952 raw
   * bytes. With it, only a supporter key which carries both signatures
   * of the root verifies under the entry.
   */
  postQuantum?: Uint8Array<ArrayBuffer>;
}

/**
 * Reads the entry of a root key: the Ed25519 public key (base64 SPKI
 * DER), alone or followed by `.` and the ML-DSA-65 public key (base64
 * SPKI DER). Whitespace around the entry is ignored (Rust's
 * `str::trim`). Throws, with the message of the Rust crate's
 * `RootKeyError`, what its `root_key_bytes` refuses, the Ed25519 key
 * first: text which is not base64, DER which is not of an Ed25519
 * public key, and key bytes which are no canonical encoding of a
 * point of the curve, or of a point of small order, which has
 * signatures verifying for any message (WebCrypto's import checks none
 * of the latter). Then what is behind the `.`: text which is not
 * base64, DER which is not of an ML-DSA-65 public key, and key bytes
 * under which anyone signs (`isWeakPostQuantumKey`).
 */
export function readRootKey(entry: string): RootKey {
  if (typeof entry !== "string") {
    throw new Error("The root key is not a string");
  }
  const [ed25519, postQuantum] = splitEntry(entry);
  const der = readEd25519Key(ed25519);
  return postQuantum === undefined
    ? { der }
    : { der, postQuantum: readPostQuantumKey(postQuantum) };
}

/**
 * The two halves of the entry of a root key: the Ed25519 public key,
 * and what is behind the `.`, if there is one. Whitespace around the
 * entry is ignored.
 */
function splitEntry(entry: string): [string, string | undefined] {
  const trimmed = trimWhitespace(entry);
  const at = trimmed.indexOf(ROOT_KEY_SEPARATOR);
  return at === -1
    ? [trimmed, undefined]
    : [trimmed.slice(0, at), trimmed.slice(at + 1)];
}

/** The SPKI DER of the Ed25519 public key of an entry, checked. */
function readEd25519Key(spki: string): Uint8Array<ArrayBuffer> {
  let der: Uint8Array<ArrayBuffer>;
  try {
    der = base64Decode(spki);
  } catch {
    throw new Error("The root key is not base64");
  }
  if (
    der.length !== ED25519_SPKI_PREFIX.length + 32 ||
    ED25519_SPKI_PREFIX.some((byte, i) => der[i] !== byte)
  ) {
    throw new Error("The root key is not the SPKI DER of an Ed25519 key");
  }
  if (!isCanonicalEd25519Key(der.subarray(ED25519_SPKI_PREFIX.length))) {
    throw new Error("The root key is not a canonical Ed25519 public key");
  }
  return der;
}

/**
 * An ML-DSA-65 public key starts with `rho`, the seed of the public
 * matrix (FIPS 204 `pkEncode`). The rest is `t1`.
 */
const ML_DSA_RHO_BYTES = 32;

/**
 * The coefficients of `t1` in an ML-DSA-65 public key: 6 polynomials
 * of 256, 10 bits each.
 */
const ML_DSA_65_T1_COEFFICIENTS = 6 * 256;

/**
 * A coefficient of `t1` (below 1024) counts as near 0, 512 or 1024
 * when it is within this of one: twice the coefficient times 2^13 is
 * then less than a step of the high bits away from 0 modulo q, so
 * subtracting it where it was added can leave the high bits of a sum
 * as they are. See `isWeakPostQuantumKey`.
 */
const ML_DSA_T1_NEAR = 32;

/**
 * Whether an ML-DSA-65 public key (its 1952 bytes) is no generated
 * key, under which anyone signs: a zeroed placeholder, say.
 *
 * FIPS 204 checks nothing of a public key but its length, and any
 * 1952 bytes decode: `rho`, then `t1`, 1536 coefficients of 10 bits in
 * 6 polynomials. To verify, `t1 * 2^13` is multiplied by the
 * challenge, a polynomial with 49 coefficients of 1 or -1, and only
 * the high bits of the result count. A coefficient of the result is
 * 49 coefficients of `t1 * 2^13`, each added or subtracted. Where
 * those are all near 0 modulo q (`t1` near 0, or near 1023,
 * `1023 * 2^13` being -1), or all near q/2 (`t1` near 512: q/2 and
 * -q/2 are the same, and 49 of them add up to q/2 again), the result
 * has the same high bits whatever the challenge. A signature then
 * needs no private key: `z` is 0, there are no hints, and the
 * challenge is a hash of public values.
 *
 * A generated key has one coefficient in 8 within 32 of 0, 512 or
 * 1024 (192 of the 1536, give or take 13), and a key anyone signs
 * under has all but a few there. More than half is refused. The Rust
 * crate's `is_weak_post_quantum_key`.
 */
export function isWeakPostQuantumKey(key: Uint8Array): boolean {
  let near = 0;
  // 4 coefficients of 10 bits in every 5 bytes, the lowest bits first
  // (FIPS 204 `SimpleBitPack`).
  for (let i = ML_DSA_RHO_BYTES; i + 5 <= key.length; i += 5) {
    const coefficients = [
      key[i] | ((key[i + 1] & 0x03) << 8),
      (key[i + 1] >> 2) | ((key[i + 2] & 0x0f) << 6),
      (key[i + 2] >> 4) | ((key[i + 3] & 0x3f) << 4),
      (key[i + 3] >> 6) | (key[i + 4] << 2),
    ];
    for (const coefficient of coefficients) {
      if ((coefficient + ML_DSA_T1_NEAR) % 512 < 2 * ML_DSA_T1_NEAR) {
        near += 1;
      }
    }
  }
  return near > ML_DSA_65_T1_COEFFICIENTS / 2;
}

/**
 * The ML-DSA-65 public key behind the `.` of an entry: its 1952 raw
 * bytes. Any 1952 bytes behind the header of the algorithm are a key
 * to FIPS 204: refused here are the ones under which anyone signs, as
 * the points of small order are for the Ed25519 key.
 */
function readPostQuantumKey(spki: string): Uint8Array<ArrayBuffer> {
  let der: Uint8Array<ArrayBuffer>;
  try {
    der = base64Decode(spki);
  } catch {
    throw new Error("The post-quantum key of the root key is not base64");
  }
  if (
    der.length !== ML_DSA_65_SPKI_PREFIX.length + ML_DSA_65_PUBLIC_KEY_BYTES ||
    ML_DSA_65_SPKI_PREFIX.some((byte, i) => der[i] !== byte)
  ) {
    throw new Error(
      "The post-quantum key of the root key is not the SPKI DER of an ML-DSA-65 key",
    );
  }
  const key = der.slice(ML_DSA_65_SPKI_PREFIX.length);
  if (isWeakPostQuantumKey(key)) {
    throw new Error(
      "The post-quantum key of the root key is no generated ML-DSA-65 key: anyone signs under it",
    );
  }
  return key;
}

/**
 * The SPKI DER of the Ed25519 public key of a root key (the entry of an
 * app, with or without the ML-DSA-65 key behind it, which is checked
 * too): its 32 raw bytes after a fixed prefix. Throws what
 * `readRootKey` throws.
 */
export function rootKeyDer(entry: string): Uint8Array<ArrayBuffer> {
  return readRootKey(entry).der;
}

/**
 * Whether a root key is given with its ML-DSA-65 key, so takes only
 * supporter keys which carry both signatures of the root. Throws what
 * `readRootKey` throws.
 */
export function rootKeyIsPostQuantum(entry: string): boolean {
  return readRootKey(entry).postQuantum !== undefined;
}

/** The id of a root key's Ed25519 SPKI DER (`rootKeyDer`). */
async function derKeyId(
  der: Uint8Array<ArrayBuffer>,
  { sha256 }: SupporterCrypto,
): Promise<string> {
  const digest = await sha256(der.slice(ED25519_SPKI_PREFIX.length));
  return hex(digest.subarray(0, 8));
}

/**
 * The id of a root key: lowercase hex of the first 8 bytes of the
 * SHA-256 of the raw 32 bytes of its Ed25519 key. The `k` of the
 * payloads the key signed, and what the platform publishes next to
 * the key. The same with and without the ML-DSA-65 key.
 *
 * `subtle` as for `checkSupporterKey`: the page's WebCrypto by default,
 * else (and for `null`) the JavaScript SHA-256 this package ships.
 */
export async function rootKeyId(
  entry: string,
  subtle?: SubtleCrypto | null,
): Promise<string> {
  const der = rootKeyDer(entry);
  return await derKeyId(der, supporterCrypto(await chooseWebCrypto(subtle)));
}

/** What the entries of an app make of the root key with an id. */
export interface RootLookup {
  /** The key to verify with. Unset when no entry is that root. */
  root?: RootKey;
  /**
   * Why no key verifies at all: an entry is no root key. With its
   * position, counted from 1.
   */
  unreadable?: string;
}

/**
 * The key among `rootKeys` which has the id `kid`, to verify with, or
 * why none verifies (`RootLookup`).
 *
 * The list is read as a whole first: an entry which is no root key
 * fails every lookup, with its position. Such an entry may be the one
 * which gives a root with its ML-DSA-65 key, mistyped: passed over, an
 * entry of the same root given as its Ed25519 key alone would decide,
 * and take keys signed with Ed25519 alone. A failure of a WebCrypto
 * given rejects, rather than reading as a root which is not trusted.
 *
 * Listing a root with its ML-DSA-65 key is what requires the
 * post-quantum signature: of a root key listed both ways (which
 * `checkRootKeys` refuses) the entry with the ML-DSA-65 key counts,
 * wherever it stands. `subtle` as for `rootKeyId`.
 */
export async function lookUpRoot(
  rootKeys: RootKeys,
  kid: string,
  subtle?: SubtleCrypto | null,
): Promise<RootLookup> {
  const chosen = supporterCrypto(await chooseWebCrypto(subtle));
  const roots: RootKey[] = [];
  for (const [i, rootKey] of rootKeys.entries()) {
    try {
      roots.push(readRootKey(rootKey));
    } catch (e) {
      return {
        unreadable: `The root key at position ${i + 1} of this build is not valid | ${
          e instanceof Error ? e.message : String(e)
        }`,
      };
    }
  }
  let ed25519Alone: RootKey | undefined;
  for (const root of roots) {
    if ((await derKeyId(root.der, chosen)) !== kid) continue;
    if (root.postQuantum !== undefined) return { root };
    ed25519Alone ??= root;
  }
  return { root: ed25519Alone };
}

/**
 * The key among `rootKeys` which has the id `kid`, to verify with:
 * `lookUpRoot`, which says how a root listed more than once is read.
 * Throws while an entry is no root key: no key verifies then.
 */
export async function findRoot(
  rootKeys: RootKeys,
  kid: string,
  subtle?: SubtleCrypto | null,
): Promise<RootKey | undefined> {
  const { root, unreadable } = await lookUpRoot(rootKeys, kid, subtle);
  if (unreadable !== undefined) throw new Error(unreadable);
  return root;
}

/**
 * The Ed25519 key among `rootKeys` which has the id `kid`, as its SPKI
 * DER: `findRoot` without the ML-DSA-65 key of the entry.
 */
export async function findRootKey(
  rootKeys: RootKeys,
  kid: string,
  subtle?: SubtleCrypto | null,
): Promise<Uint8Array<ArrayBuffer> | undefined> {
  return (await findRoot(rootKeys, kid, subtle))?.der;
}

/**
 * Checks the root keys an app hardcodes, for a test of the app: every
 * entry is an Ed25519 public key, alone or with an ML-DSA-65 public
 * key behind it, listed once (a root key is given one way, with its
 * ML-DSA-65 key or without), and none is the test root of the
 * fixture, or has its ML-DSA-65 key: anyone can sign with both. Then
 * either every entry has an ML-DSA-65 key, or none has: a key names
 * its root, and under a root key given without one, a quantum computer
 * signs supporter keys the app takes, whatever the other entries
 * require. Throws with the reason, the message of the Rust crate's
 * `check_root_keys`. Resolves to their ids, in order, to compare with
 * what the platform published. An empty list is fine: no key verifies
 * then. `subtle` as for `rootKeyId`.
 */
export async function checkRootKeys(
  rootKeys: RootKeys,
  subtle?: SubtleCrypto | null,
): Promise<string[]> {
  const chosen = supporterCrypto(await chooseWebCrypto(subtle));
  const ids: string[] = [];
  const withoutPostQuantum: string[] = [];
  const roots: RootKey[] = [];
  for (const [i, rootKey] of rootKeys.entries()) {
    try {
      roots.push(readRootKey(rootKey));
    } catch (e) {
      throw new Error(
        `The root key at position ${i + 1} is not valid | ${e instanceof Error ? e.message : String(e)}`,
      );
    }
  }
  for (const root of roots) {
    const id = await derKeyId(root.der, chosen);
    if (ids.includes(id)) {
      throw new Error(`The root key ${id} is listed twice`);
    }
    if (id === FIXTURE_ROOT_KEY_ID) {
      throw new Error(
        `The root key ${id} is the test root of the fixture, which is public: a release never trusts it`,
      );
    }
    if (
      root.postQuantum !== undefined &&
      hex(await chosen.sha256(root.postQuantum)) ===
        FIXTURE_ROOT_POST_QUANTUM_KEY_SHA256
    ) {
      throw new Error(
        `The post-quantum key of the root key ${id} is the one of the test root of the fixture, which is public: a release never trusts it`,
      );
    }
    if (root.postQuantum === undefined) withoutPostQuantum.push(id);
    ids.push(id);
  }
  // Checked after the entries one by one: a root key listed both ways
  // is a mixed list too, and "listed twice" says what is wrong.
  if (withoutPostQuantum.length > 0 && withoutPostQuantum.length < ids.length) {
    throw new Error(
      `Only some root keys of the list have a post-quantum key: under the others (${withoutPostQuantum.join(", ")}) a quantum computer signs supporter keys for the whole app`,
    );
  }
  return ids;
}
