import {
  ML_DSA_65_PUBLIC_KEY_BYTES,
  ML_DSA_65_SIGNATURE_BYTES,
  chooseWebCrypto,
  supporterCrypto,
  verifyMlDsa65,
} from "./crypto.ts";
import { base64urlDecode, base64urlEncode, concatBytes, utf8 } from "./encoding.ts";
import {
  FORMAT_VERSION,
  HYBRID_FORMAT_VERSION,
  MAX_PAYLOAD_BYTES,
  decodePayloadMap,
  isDate,
  payloadRootKeyId,
  readPayload,
  type SupporterPayload,
} from "./payload.ts";
import {
  ML_DSA_65_SPKI_PREFIX,
  REVOKED,
  type RootKeys,
  lookUpRoot,
} from "./roots.ts";
import type { SignedSupporterKey } from "./types.ts";

/** Where "Become a supporter" leads. */
export const SUPPORTER_URL = "https://mogh.tech/supporter";

/** The length of the nonce the browser draws, in bytes. */
export const NONCE_BYTES = 32;

/** A nonce for one `GetSupporterKey`, see `newNonce`. */
export interface Nonce {
  bytes: Uint8Array<ArrayBuffer>;
  /** base64url without padding: the `nonce` of the request. */
  encoded: string;
}

/**
 * Draws the nonce of a `GetSupporterKey`: 32 random bytes. Draw a new
 * one for every request, never reuse one from an earlier response or
 * from storage: the server's signature over it is what tells a live
 * answer from a captured one.
 */
export function newNonce(): Nonce {
  const bytes = crypto.getRandomValues(new Uint8Array(NONCE_BYTES));
  return { bytes, encoded: base64urlEncode(bytes) };
}

/** A verified supporter key: what the badge shows. */
export type Supporter = SupporterPayload;

export interface VerifySupporterKeyOptions {
  /** This app: `komodo` or `cicada`. The key has to be for it. */
  app: string;
  /**
   * The `YYYY-MM-DD` this release was published: the `releaseDate` of
   * the app's package.json, which its vite config defines with
   * `mogh_supporter/vite`. Never the current date, nor the day of the
   * build: a key keeps working on every release it covered, forever,
   * so the comparison is against the release, not the clock.
   */
  releaseDate: string;
  /** The nonce the request was made with. */
  nonce: Nonce | Uint8Array;
  /** What the server answered. */
  response: SignedSupporterKey | null | undefined;
  /**
   * The root public keys this app trusts, hardcoded in the app: each
   * app has its own. The root of a key is found among them by the id
   * derived from each. Without one nothing verifies. A root key given
   * with its ML-DSA-65 key (`<Ed25519 key>.<ML-DSA-65 key>`) takes
   * only a key which carries both signatures of the root.
   */
  rootKeys: RootKeys;
  /** The revoked key ids. Default: `REVOKED`. */
  revoked?: readonly string[];
  /**
   * The WebCrypto to verify the Ed25519 signatures and hashes with,
   * used as given. By default the page's `crypto.subtle` where it does
   * Ed25519, else the JavaScript implementation this package ships
   * (`@noble/ed25519` and `@noble/hashes`), with the same verdicts: a
   * page which is not a secure context (plain http from another host
   * than localhost) has no WebCrypto, and browsers before Chrome 137,
   * Safari 17 and Firefox 130 have it without Ed25519. `null` takes
   * the JavaScript implementation whatever the page has. The ML-DSA-65
   * signatures are verified in JavaScript either way
   * (`@noble/post-quantum`).
   */
  subtle?: SubtleCrypto | null;
}

/** Why a response shows no badge. */
export class SupporterKeyError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "SupporterKeyError";
  }
}

function decodeField(
  response: SignedSupporterKey,
  name: keyof SignedSupporterKey,
  length?: number,
): Uint8Array<ArrayBuffer> {
  const text = response[name];
  if (typeof text !== "string") {
    throw new SupporterKeyError(`The \`${name}\` of the response is not text`);
  }
  let bytes: Uint8Array<ArrayBuffer>;
  try {
    bytes = base64urlDecode(text);
  } catch (e) {
    throw new SupporterKeyError(
      `The \`${name}\` of the response is not base64url without padding (${
        e instanceof Error ? e.message : e
      })`,
    );
  }
  if (length !== undefined && bytes.length !== length) {
    throw new SupporterKeyError(
      `The \`${name}\` of the response is ${bytes.length} bytes, expected ${length}`,
    );
  }
  return bytes;
}

/** What the answer for a key with a post-quantum signature has more. */
interface PostQuantum {
  /** `SPq`. */
  payloadSig: Uint8Array<ArrayBuffer>;
  /** `I2q`, the raw key. */
  instancePublicKey: Uint8Array<ArrayBuffer>;
  /** `SNq`. */
  nonceSig: Uint8Array<ArrayBuffer>;
}

const POST_QUANTUM_FIELDS = [
  "payload_sig_post_quantum",
  "instance_public_key_post_quantum",
  "nonce_sig_post_quantum",
] as const;

/**
 * The three `post_quantum` fields of a response: all of them, for a
 * key with a post-quantum signature, or none (`undefined`). A field
 * which is `null` counts as left out.
 */
function decodePostQuantum(
  response: SignedSupporterKey,
): PostQuantum | undefined {
  const given = POST_QUANTUM_FIELDS.filter(
    (name) => response[name] !== undefined && response[name] !== null,
  );
  if (given.length === 0) return undefined;
  if (given.length !== POST_QUANTUM_FIELDS.length) {
    throw new SupporterKeyError(
      `The response has ${given.length} of the 3 post-quantum fields: a key has all of them, or none`,
    );
  }
  return {
    payloadSig: decodeField(
      response,
      "payload_sig_post_quantum",
      ML_DSA_65_SIGNATURE_BYTES,
    ),
    instancePublicKey: decodeField(
      response,
      "instance_public_key_post_quantum",
      ML_DSA_65_PUBLIC_KEY_BYTES,
    ),
    nonceSig: decodeField(
      response,
      "nonce_sig_post_quantum",
      ML_DSA_65_SIGNATURE_BYTES,
    ),
  };
}

/**
 * Verifies a `GetSupporterKey` response offline, and throws with the
 * reason when it shows no badge (a `SupporterKeyError`, or whatever
 * decoding or a WebCrypto given threw). `verifySupporterKey` is this
 * with the reason logged instead.
 *
 * The Ed25519 signatures and hashes are checked with the page's
 * WebCrypto where it does Ed25519, else in JavaScript (see `subtle`):
 * a page which is not a secure context, eg.
 * `http://192.168.1.10:9120`, verifies all the same. The ML-DSA-65
 * signatures are checked in JavaScript on every page. In order:
 *
 * 1. The response is decoded: `payload_sig` 64 bytes,
 *    `instance_public_key` 32, `nonce_sig` 64, `payload` at most 4 KiB.
 *    A key with a post-quantum signature answers with three fields
 *    more, all of them or none: `payload_sig_post_quantum` 3309 bytes,
 *    `instance_public_key_post_quantum` 1952,
 *    `nonce_sig_post_quantum` 3309.
 * 2. The payload's `k` picks the root key in `rootKeys`, nothing else
 *    of it is trusted yet. `rootKeys` is read as a whole: while an
 *    entry is no root key, the key is refused here, with the position
 *    of the entry and the reason.
 * 3. The root verifies `payload_sig` over the root message:
 *    `payload || instance_public_key`, and for a key with a
 *    post-quantum signature `payload || instance_public_key || F`,
 *    where `F` is the SHA-256 of the SPKI DER of
 *    `instance_public_key_post_quantum`. A root key given with its
 *    ML-DSA-65 key takes only a key with a post-quantum signature, and
 *    verifies `payload_sig_post_quantum` over the same bytes too. A
 *    root key given as its Ed25519 key alone verifies the Ed25519
 *    signature of either kind of key, and nothing more: this build
 *    does not know the root's ML-DSA-65 key.
 * 4. Now trusted, the payload has `v` 1, or 2 for a key with a
 *    post-quantum signature, and `a` this app.
 * 5. The instance key verifies `nonce_sig` over
 *    `UTF-8("{app}-supporter-v1") || nonce || SHA-256(payload)` for the
 *    nonce this page drew: a captured response, or a proxy without the
 *    instance private key, verifies for no other nonce. Under a root
 *    key given with its ML-DSA-65 key, the ML-DSA-65 instance key
 *    verifies `nonce_sig_post_quantum` over the same bytes too.
 * 6. `releaseDate` is at most `c`.
 * 7. `i` is not in `revoked`.
 */
export async function checkSupporterKey(
  options: VerifySupporterKeyOptions,
): Promise<Supporter> {
  const {
    app,
    releaseDate,
    response,
    rootKeys,
    revoked = REVOKED,
  } = options;
  // Chosen once: the root lookup gets the choice, not the option.
  const subtle = await chooseWebCrypto(options.subtle);
  const { sha256, verifyEd25519 } = supporterCrypto(subtle);
  const nonce =
    options.nonce instanceof Uint8Array ? options.nonce : options.nonce.bytes;
  if (nonce.length !== NONCE_BYTES) {
    throw new SupporterKeyError(
      `The nonce is ${nonce.length} bytes, expected ${NONCE_BYTES}`,
    );
  }
  if (typeof releaseDate !== "string" || !isDate(releaseDate)) {
    throw new SupporterKeyError("The release date is not a `YYYY-MM-DD` date");
  }
  if (response === null || response === undefined) {
    throw new SupporterKeyError("No supporter key is configured");
  }
  if (typeof response !== "object") {
    throw new SupporterKeyError("The response is not an object");
  }

  // 1
  const payload = decodeField(response, "payload");
  if (payload.length === 0 || payload.length > MAX_PAYLOAD_BYTES) {
    throw new SupporterKeyError(
      `The payload is ${payload.length} bytes, expected 1 to ${MAX_PAYLOAD_BYTES}`,
    );
  }
  const payloadSig = decodeField(response, "payload_sig", 64);
  const instancePublicKey = decodeField(response, "instance_public_key", 32);
  const nonceSig = decodeField(response, "nonce_sig", 64);
  const postQuantum = decodePostQuantum(response);

  // 2
  if (!Array.isArray(rootKeys)) {
    throw new SupporterKeyError(
      "No root keys are given: the app passes the ones it trusts",
    );
  }
  const map = decodePayloadMap(payload);
  // The root whose id, derived from its key, the payload names.
  const kid = payloadRootKeyId(map);
  const { root, unreadable } = await lookUpRoot(rootKeys, kid, subtle);
  // An entry of the app is no root key: no key verifies.
  if (unreadable !== undefined) throw new SupporterKeyError(unreadable);
  if (root === undefined) {
    throw new SupporterKeyError(`No root key with the id ${kid} is trusted`);
  }

  // 3: the root key's raw 32 bytes end its SPKI DER.
  const rootKey = root.der.slice(root.der.length - 32);
  const signed =
    postQuantum === undefined
      ? concatBytes(payload, instancePublicKey)
      : concatBytes(
          payload,
          instancePublicKey,
          // `F`, the fingerprint of the ML-DSA-65 instance key.
          await sha256(
            concatBytes(
              new Uint8Array(ML_DSA_65_SPKI_PREFIX),
              postQuantum.instancePublicKey,
            ),
          ),
        );
  if (!(await verifyEd25519(rootKey, payloadSig, signed))) {
    throw new SupporterKeyError("The root signature does not verify");
  }
  // Which signatures the root has to have made is decided by how the
  // app gives the root key, never by the response.
  const bothSignatures = root.postQuantum !== undefined;
  if (root.postQuantum !== undefined) {
    if (postQuantum === undefined) {
      throw new SupporterKeyError(
        `The key has no post-quantum signature, which the root key ${kid} requires here`,
      );
    }
    if (!verifyMlDsa65(root.postQuantum, postQuantum.payloadSig, signed)) {
      throw new SupporterKeyError(
        "The post-quantum root signature does not verify",
      );
    }
  }

  // 4
  const supporter = readPayload(map);
  const version =
    postQuantum === undefined ? FORMAT_VERSION : HYBRID_FORMAT_VERSION;
  if (supporter.version !== version) {
    throw new SupporterKeyError(
      `The key has the format version ${supporter.version}, a key ${
        postQuantum === undefined ? "without" : "with"
      } a post-quantum signature has ${version}`,
    );
  }
  if (supporter.app !== app) {
    throw new SupporterKeyError(
      `The key is for \`${supporter.app}\`, this app is \`${app}\``,
    );
  }

  // 5
  const message = concatBytes(
    utf8(`${app}-supporter-v1`),
    nonce,
    await sha256(payload),
  );
  if (!(await verifyEd25519(instancePublicKey, nonceSig, message))) {
    throw new SupporterKeyError("The nonce signature does not verify");
  }
  if (
    bothSignatures &&
    (postQuantum === undefined ||
      !verifyMlDsa65(postQuantum.instancePublicKey, postQuantum.nonceSig, message))
  ) {
    throw new SupporterKeyError(
      "The post-quantum nonce signature does not verify",
    );
  }

  // 6
  if (!(releaseDate <= supporter.covers)) {
    throw new SupporterKeyError(
      `The key covers releases up to ${supporter.covers}, this release is ${releaseDate}`,
    );
  }

  // 7
  if (revoked.includes(supporter.id)) {
    throw new SupporterKeyError(`The key ${supporter.id} is revoked`);
  }

  return supporter;
}

/**
 * Verifies a `GetSupporterKey` response offline (`checkSupporterKey`):
 * the supporter to show a badge for, or `null` for no badge, whatever
 * the reason, which is logged with `console.debug`. Never throws. Call
 * it once per page load and keep the result in memory, not in storage.
 */
export async function verifySupporterKey(
  options: VerifySupporterKeyOptions,
): Promise<Supporter | null> {
  try {
    return await checkSupporterKey(options);
  } catch (e) {
    console.debug(
      "No supporter badge:",
      e instanceof Error ? `${e.name}: ${e.message}` : e,
    );
    return null;
  }
}
