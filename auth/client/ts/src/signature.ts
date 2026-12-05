// Signed requests: the scheme mogh_auth_server verifies, as
// mogh_auth_client's `signature` module signs it in Rust. A request is
// authenticated by signatures over its host, method, path, a timestamp,
// a nonce and the sha256 of its body, made with a signing key whose
// public half the server knows. The private key is never sent.
//
// A request is signed twice where the runtime can (`"hybrid"`): by the
// Ed25519 key, and by the ML-DSA-65 key derived from the same private
// key, which a quantum computer finding the Ed25519 private key from
// its public key can't make. Where the runtime's WebCrypto has no
// ML-DSA-65 it is signed by the Ed25519 key alone (`"ed25519"`), which
// is what a server before mogh_auth 12 takes.
//
// Everything here runs on WebCrypto (`crypto.subtle`), so it works the
// same in node, Deno, Bun and the browser, as far as each has the
// algorithms.
//
// Sign every attempt anew, right before sending: the server refuses a
// signature it has seen, and one older than its tolerance (about a
// second by default), see `fetchSignedJson` in `request.ts`.

/** The public key of the signing key, base64 spki der. */
export const API_PUBLIC_KEY_HEADER = "x-api-public-key";
/**
 * The ML-DSA-65 public key of a request signed with both keys
 * (`"hybrid"`): base64 spki der, 2632 characters. The server compares
 * its fingerprint with the one it keeps for the signing key. A request
 * without it is signed with the Ed25519 key alone.
 */
export const API_PQ_PUBLIC_KEY_HEADER = "x-api-pq-public-key";
/**
 * The host the request is signed for (`urlHost` of the server's
 * address). The server verifies the signature for it, once it is one of
 * the hosts the server is configured with.
 */
export const API_HOST_HEADER = "x-api-host";
/** Unix milliseconds, when the request was signed. */
export const API_TIMESTAMP_HEADER = "x-api-timestamp";
/** A random value making every signature unique. */
export const API_NONCE_HEADER = "x-api-nonce";
/**
 * The signature: the base64 of the 64 byte Ed25519 signature followed
 * by the 3309 byte ML-DSA-65 one (4500 characters), or of the Ed25519
 * signature alone (88 characters).
 */
export const API_SIGNATURE_HEADER = "x-api-signature";

/**
 * The first line of the message the Ed25519 signature alone is over
 * (`signedMessage`): the format (`MOGH1`) and the signature primitive.
 * A signature made with the same key for anything else never verifies
 * as a request, and a later format or another primitive gets another
 * first line.
 */
export const SIGNED_REQUEST_VERSION = "MOGH1-ED25519";

/**
 * The first line of the message a request signed with both keys is
 * over (`hybridSignedMessage`): the format (`MOGH2`) and the two
 * signature primitives.
 */
export const HYBRID_SIGNED_REQUEST_VERSION = "MOGH2-ED25519-MLDSA65";

/**
 * How the error starts (`401`) which a server answers a request with
 * that is signed with the Ed25519 key alone, where it only takes one
 * signed with both keys: the key signed with both before (or was
 * registered with its fingerprint), or the server takes nothing else.
 * The key itself is fine: the client has to sign with both
 * (`"hybrid"`), in a runtime whose WebCrypto has ML-DSA-65.
 * `fetchSignedJson` adds what this client lacked to the `trace`.
 */
export const POST_QUANTUM_SIGNATURE_REQUIRED =
  "A post-quantum signature is required";

/**
 * How a request is signed, as the Rust client's `SignatureScheme`:
 * - `"hybrid"`: an Ed25519 and an ML-DSA-65 signature
 *   (`HYBRID_SIGNED_REQUEST_VERSION`, six headers), by the two keys of
 *   the private key. Needs ML-DSA-65 in the runtime's WebCrypto
 *   (`postQuantumSignaturesSupported`), and a server on mogh_auth 12 or
 *   later.
 * - `"ed25519"`: the Ed25519 signature alone (`SIGNED_REQUEST_VERSION`,
 *   five headers): for a server before 12, which takes no other. A
 *   server refuses it for a key which signed with both before
 *   (`POST_QUANTUM_SIGNATURE_REQUIRED`).
 *
 * Left unset, a request is signed `"hybrid"` with keys which have their
 * ML-DSA-65 key (`SigningKeys.postQuantum`, where the runtime has
 * ML-DSA-65), `"ed25519"` otherwise.
 */
export type SignatureScheme = "hybrid" | "ed25519";

/** The options of the functions making signed request headers. */
export type SignatureOptions = {
  /**
   * Force the scheme (`SignatureScheme`). Default: `"hybrid"` where the
   * keys have their ML-DSA-65 key, `"ed25519"` otherwise.
   */
  scheme?: SignatureScheme | undefined;
};

/**
 * How the error starts (`401`) which a server answers a request with
 * that is signed for a host (`X-API-HOST`) it is not configured with.
 * It is the server which has to change (the address the client uses
 * belongs in its hosts), or the address of the client: no other key
 * would get through.
 */
export const SIGNED_FOR_ANOTHER_HOST =
  "Signed for a host this server is not configured as";

/**
 * How the error starts (`401`) which a server answers a request with
 * whose timestamp is further from its clock than it tolerates. The
 * clocks have to agree (or the request took too long to arrive): a
 * request signed anew may get through, see `fetchSignedJson`.
 */
export const SIGNED_AT_ANOTHER_TIME =
  "Signed at a time too far from the clock of this server";

/**
 * The key pair requests are signed with, parsed once (`signingKeys`)
 * rather than for every request.
 */
export type SigningKeys = {
  /** The Ed25519 private key, usable for `crypto.subtle.sign` only. */
  readonly privateKey: CryptoKey;
  /**
   * The Ed25519 public key, base64 spki der: the form the server
   * stores, sent in `X-API-PUBLIC-KEY`.
   */
  readonly publicKey: string;
  /**
   * The ML-DSA-65 key derived from the private key, which requests are
   * signed with too (`"hybrid"`). `undefined` where the runtime's
   * WebCrypto has no ML-DSA-65: requests are then signed with the
   * Ed25519 key alone.
   */
  readonly postQuantum?: PostQuantumKey | undefined;
};

/**
 * The ML-DSA-65 key (FIPS 204) which goes with an Ed25519 signing key:
 * derived from its private key as mogh_pki derives it (`seed =
 * HKDF-SHA256(the Ed25519 seed, salt: none, info: "mogh_pki ML-DSA-65
 * seed v1", 32 bytes)`), so every client of the key has the same one.
 */
export type PostQuantumKey = {
  /** The ML-DSA-65 private key, usable for `crypto.subtle.sign` only. */
  readonly privateKey: CryptoKey;
  /**
   * The ML-DSA-65 public key, base64 spki der (2632 characters), sent
   * in `X-API-PQ-PUBLIC-KEY`.
   */
  readonly publicKey: string;
  /**
   * Its fingerprint: the base64 sha256 of its spki der (44
   * characters). What the server keeps of it once the key is
   * enrolled, and what follows the public key in
   * `hybridPublicKey(keys)`.
   */
  readonly fingerprint: string;
};

/** What a request signature covers. Every field is signed as it is given. */
export type SignedRequest = {
  /**
   * The host of the server the request is for (`urlHost`): its
   * lowercase `host[:port]`.
   */
  host: string;
  /** The request method exactly as it is sent (`POST`). */
  method: string;
  /**
   * The path and query the server receives (eg. `/read?x=1`), never
   * the scheme and host.
   */
  pathAndQuery: string;
  /** Unix milliseconds. */
  timestamp: number;
  /** A random value, see `validNonce` and `randomNonce`. */
  nonce: string;
  /** The request body exactly as sent, empty for none. */
  body: Uint8Array | string;
};

const ENCODER = new TextEncoder();

/**
 * The accepted forms of a private key, as the errors name them. A key
 * is never repeated in an error.
 */
const INLINE_KEY_FORMS =
  "a private key given inline must be pkcs8 encoded (pem, or base64 der) or exactly 32 raw bytes";
const NOT_A_PRIVATE_KEY =
  "Private key must be 32 characters or less, or pkcs8 encoded.";

/** The Ed25519 algorithm identifier's OID (RFC 8410), as DER encodes it. */
const ED25519_OID = [0x2b, 0x65, 0x70];
/** The X25519 OID: a key of the other algorithm, refused saying so. */
const X25519_OID = [0x2b, 0x65, 0x6e];
/** A pkcs8 v1 PrivateKeyInfo of an Ed25519 key, up to its 32 byte seed. */
const PKCS8_V1_PREFIX = hexBytes("302e020100300506032b657004220420");
/** A SubjectPublicKeyInfo of an Ed25519 key, up to its 32 raw bytes. */
const SPKI_PREFIX = hexBytes("302a300506032b6570032100");
/**
 * A SubjectPublicKeyInfo of an ML-DSA-65 key (RFC 9881: algorithm
 * 2.16.840.1.101.3.4.3.18, no parameters), up to its 1952 raw bytes.
 */
const PQ_SPKI_PREFIX = hexBytes("308207b2300b0609608648016503040312038207a100");
/** The length of an ML-DSA-65 public key. */
const PQ_PUBLIC_KEY_LEN = 1952;
/** The length of an Ed25519 signature. */
const ED25519_SIGNATURE_LEN = 64;
/** The length of an ML-DSA-65 signature. */
const PQ_SIGNATURE_LEN = 3309;
/** What the seed of the ML-DSA-65 key of an Ed25519 key is derived with. */
const PQ_SEED_INFO = "mogh_pki ML-DSA-65 seed v1";
/** The WebCrypto algorithm of the post-quantum key. */
const ML_DSA_65 = { name: "ML-DSA-65" } as const;

/**
 * Where ML-DSA-65 is found, for the errors which tell a runtime lacks
 * it: Node.js per its docs (since 24.7, built with OpenSSL 3.5 or
 * later), Deno and Chromium as tested (2.9.8; 159, the build
 * Playwright 1.65 drives).
 */
export const ML_DSA_RUNTIMES =
  "eg. Node.js 24.7 or later built with OpenSSL 3.5 or later, Deno 2.9, Chromium 159";

/**
 * What signing with both keys in a runtime without ML-DSA-65 throws,
 * and the start of what `hybridPublicKey` throws there.
 */
const NO_ML_DSA = `The WebCrypto of this runtime has no ML-DSA-65, which the post-quantum key of a signing key (and the signature of a request with both keys, scheme "hybrid") needs: use a runtime which has it (${ML_DSA_RUNTIMES})`;

/**
 * Parses the private key of a signing key, deriving its public key,
 * for `signedRequestHeaders` and `requestSigner`. The key is taken as
 * mogh_pki takes it:
 * - pkcs8 pem (rfc7468, openssl, `-----BEGIN PRIVATE KEY-----`),
 * - pkcs8 base64 der (the pem body), v1 or v2 (whose embedded public
 *   key is dropped, the key derives it),
 * - raw key bytes: a value of 32 characters or fewer (its UTF-8 bytes,
 *   exactly as given) is the Ed25519 seed itself, zero padded to 32.
 *   That is how the random keys a server hands out (an onboarding or
 *   recovery key of exactly 32 characters) are used. With
 *   `inline: true`, for a key a person writes down, a shorter raw
 *   value is refused instead: `changeme` would be a key anybody finds
 *   from its public key.
 *
 * A value which reads like the path of a key file (`file:...`, `./`,
 * `~/`, a `.key` / `.pem` ending) is refused: it is no key, and taken
 * as raw bytes the path would be the key. A key of another algorithm
 * (an X25519 key), the all zero seed, and an empty value are refused.
 * The errors name the accepted forms, never the value. A value which
 * is no string (in plain javascript: a `Buffer`, as a key file read
 * without an encoding gives) rejects with a `TypeError` saying to pass
 * the text.
 *
 * Where the runtime's WebCrypto has ML-DSA-65
 * (`postQuantumSignaturesSupported`), the ML-DSA-65 key of the private
 * key is derived too (`postQuantum`), and requests are signed with both
 * keys by default. Elsewhere `postQuantum` is `undefined`, and requests
 * are signed with the Ed25519 key alone. Any other failure (one which
 * doesn't say the runtime lacks ML-DSA-65) rejects.
 */
export async function signingKeys(
  privateKey: string,
  options?: { inline?: boolean },
): Promise<SigningKeys> {
  const seed = parseSeed(privateKey, options?.inline === true);
  try {
    const der = concatBytes(PKCS8_V1_PREFIX, seed);
    const subtle = webCrypto().subtle;
    try {
      // The public half of an Ed25519 key is derived, not stored: the
      // jwk of the private key carries it (`x`).
      const extractable = await subtle.importKey(
        "pkcs8",
        der,
        { name: "Ed25519" },
        true,
        ["sign"],
      );
      const jwk = await subtle.exportKey("jwk", extractable);
      if (typeof jwk.x !== "string") {
        throw new Error("Failed to derive the public key of the private key");
      }
      const publicKey = base64Encode(
        concatBytes(SPKI_PREFIX, base64UrlDecode(jwk.x)),
      );
      // What is kept can sign and nothing else.
      const signing = await subtle.importKey(
        "pkcs8",
        der,
        { name: "Ed25519" },
        false,
        ["sign"],
      );
      const postQuantum = (await postQuantumSignaturesSupported())
        ? await postQuantumKeyOf(seed)
        : undefined;
      return { privateKey: signing, publicKey, postQuantum };
    } finally {
      der.fill(0);
    }
  } finally {
    seed.fill(0);
  }
}

/**
 * A new Ed25519 key pair: the private key as base64 pkcs8 der (the
 * form `signingKeys` takes, and the one a server's `CreateSigningKey`
 * returns), and the public key as base64 spki der.
 *
 * Where the runtime's WebCrypto has ML-DSA-65, also the fingerprint of
 * the key's ML-DSA-65 key (`postQuantumFingerprint`) and the public key
 * followed by it (`hybridPublicKey`, `<public key>.<fingerprint>`): the
 * form to register the key with (`CreateSigningKey`'s `public_key`)
 * when every client which signs with it signs with both keys. The
 * server then takes no request of it signed with the Ed25519 key alone.
 * Registered as `publicKey`, it is enrolled by its first request signed
 * with both keys instead.
 */
export async function generateSigningKey(): Promise<{
  privateKey: string;
  publicKey: string;
  postQuantumFingerprint?: string | undefined;
  hybridPublicKey?: string | undefined;
}> {
  const subtle = webCrypto().subtle;
  const pair = (await subtle.generateKey({ name: "Ed25519" }, true, [
    "sign",
    "verify",
  ])) as CryptoKeyPair;
  const privateKey = base64Encode(
    new Uint8Array(await subtle.exportKey("pkcs8", pair.privateKey)),
  );
  const keys = await signingKeys(privateKey);
  if (!keys.postQuantum) return { privateKey, publicKey: keys.publicKey };
  return {
    privateKey,
    publicKey: keys.publicKey,
    postQuantumFingerprint: keys.postQuantum.fingerprint,
    hybridPublicKey: hybridPublicKey(keys),
  };
}

/**
 * The public key of `keys` followed by the fingerprint of its ML-DSA-65
 * key: `<public key>.<fingerprint>` (105 characters), as mogh_pki's key
 * CLI prints a public key. Given to a server's `CreateSigningKey` as
 * the `public_key`, the key is enrolled from the start: the server
 * takes its requests signed with both keys only. A client prints it for
 * whoever registers the key: the fingerprint is derived from the
 * private key, nothing else can tell it.
 *
 * Throws where the runtime's WebCrypto has no ML-DSA-65
 * (`keys.postQuantum` is `undefined`).
 */
export function hybridPublicKey(keys: SigningKeys): string {
  if (!keys.postQuantum) {
    throw new Error(
      `${NO_ML_DSA}. Register the public key alone instead: it is enrolled by its first request signed with both keys`,
    );
  }
  return `${keys.publicKey}.${keys.postQuantum.fingerprint}`;
}

/**
 * Whether the runtime's WebCrypto has ML-DSA-65, so requests can be
 * signed with both keys (`"hybrid"`). Found out once, by deriving,
 * exporting and signing with a key as `signingKeys` does, and kept:
 * never by the version of the runtime.
 *
 * `false` when WebCrypto says it doesn't know the algorithm or the key
 * format (a `NotSupportedError`, or the `TypeError` of a key format it
 * doesn't know, as runtimes before ML-DSA throw). Any other failure
 * rejects (and is found out anew the next time): it says nothing about
 * what the runtime has.
 */
export function postQuantumSignaturesSupported(): Promise<boolean> {
  postQuantumSupport ??= probePostQuantum().catch((error: unknown) => {
    postQuantumSupport = undefined;
    throw error;
  });
  return postQuantumSupport;
}

let postQuantumSupport: Promise<boolean> | undefined;

async function probePostQuantum(): Promise<boolean> {
  const subtle = webCrypto().subtle;
  try {
    const seed = new Uint8Array(32).fill(1);
    const key = await postQuantumKeyOf(seed);
    const message = ENCODER.encode(HYBRID_SIGNED_REQUEST_VERSION);
    await subtle.sign(ML_DSA_65, key.privateKey, message);
    return true;
  } catch (error) {
    if (lacksAlgorithm(error)) return false;
    throw error;
  }
}

/**
 * Whether WebCrypto refused with what a runtime throws for an
 * algorithm or key format it doesn't have: a `NotSupportedError`
 * (an algorithm), or a `TypeError` (a key format, `raw-seed`, which
 * isn't one of the formats the runtime knows).
 */
function lacksAlgorithm(error: unknown): boolean {
  if (error instanceof TypeError) return true;
  return (
    !!error &&
    typeof error === "object" &&
    (error as { name?: unknown }).name === "NotSupportedError"
  );
}

/**
 * The ML-DSA-65 signing key of a 32 byte seed (FIPS 204 KeyGen from a
 * seed): WebCrypto's `raw-seed` format, which TypeScript's DOM types
 * don't name yet.
 */
async function importSeed(
  seed: Uint8Array<ArrayBuffer>,
  extractable: boolean,
): Promise<CryptoKey> {
  return await webCrypto().subtle.importKey(
    "raw-seed" as "raw",
    seed,
    ML_DSA_65,
    extractable,
    ["sign"],
  );
}

/**
 * The ML-DSA-65 key of the Ed25519 key of `ed25519Seed` (mogh_pki's
 * `pq::seed_of_signature_key`):
 * `HKDF-SHA256(ikm: the seed, salt: empty, info: PQ_SEED_INFO, 32
 * bytes)` is the seed of the ML-DSA-65 key (FIPS 204 KeyGen from a
 * seed, WebCrypto's `raw-seed`).
 */
async function postQuantumKeyOf(
  ed25519Seed: Uint8Array,
): Promise<PostQuantumKey> {
  const subtle = webCrypto().subtle;
  const ikm = await subtle.importKey(
    "raw",
    bufferSource(ed25519Seed),
    "HKDF",
    false,
    ["deriveBits"],
  );
  const seed = new Uint8Array(
    await subtle.deriveBits(
      {
        name: "HKDF",
        hash: "SHA-256",
        salt: new Uint8Array(0),
        info: ENCODER.encode(PQ_SEED_INFO),
      },
      ikm,
      256,
    ),
  );
  try {
    // The public key is derived, not stored: the jwk of the private
    // key carries it (`pub`), as it does for Ed25519.
    const extractable = await importSeed(seed, true);
    const jwk = (await subtle.exportKey("jwk", extractable)) as JsonWebKey & {
      pub?: unknown;
    };
    const raw = typeof jwk.pub === "string" ? base64UrlDecode(jwk.pub) : null;
    if (raw?.length !== PQ_PUBLIC_KEY_LEN) {
      throw new Error(
        "Failed to derive the ML-DSA-65 public key of the private key",
      );
    }
    const spki = concatBytes(PQ_SPKI_PREFIX, raw);
    const privateKey = await importSeed(seed, false);
    const fingerprint = base64Encode(
      new Uint8Array(await subtle.digest("SHA-256", spki)),
    );
    return { privateKey, publicKey: base64Encode(spki), fingerprint };
  } finally {
    seed.fill(0);
  }
}

/**
 * The host a request to `url` (an `http(s)` or `ws(s)` url) is signed
 * for: its lowercase `host[:port]`, without the port when it is the
 * default of the scheme. `https://Example.com/auth` is `example.com`,
 * `http://10.0.0.5:9120` is `10.0.0.5:9120`, and `http://[::1]:80` is
 * `[::1]`. The server derives the hosts it accepts signatures for the
 * same way, from the origins it is configured with.
 *
 * A url with credentials (`https://user:password@example.com`) is an
 * error, which doesn't repeat them: `fetch` does not send such a url
 * (and its own error would repeat them). The credentials of a proxy in
 * front of the server go as an `Authorization: Basic ...` header, which
 * the server passes over next to a signature (`fetchSignedResponse`).
 */
export function urlHost(url: string | URL): string {
  return urlOriginHost(parseUrl(url));
}

function parseUrl(url: string | URL): URL {
  if (url instanceof URL) return url;
  try {
    return new URL(url.trim());
  } catch {
    throw new Error("Invalid url, expected eg. https://example.com");
  }
}

function urlOriginHost(url: URL): string {
  if (!["http:", "https:", "ws:", "wss:"].includes(url.protocol)) {
    throw new Error(
      "The url is not an http(s) url, expected eg. https://example.com",
    );
  }
  if (url.username || url.password) {
    throw new Error(
      "The url carries credentials (user:password@), which fetch does not send: pass them as an `Authorization: Basic ...` header instead, expected eg. https://example.com",
    );
  }
  if (!url.hostname) {
    throw new Error("The url has no host, expected eg. https://example.com");
  }
  const hostname = url.hostname.toLowerCase();
  const host = url.port ? `${hostname}:${url.port}` : hostname;
  if (!validHost(host)) {
    throw new Error(
      "The host of the url is not a host name or ip address, expected eg. https://example.com",
    );
  }
  return host;
}

/**
 * The path and query of `url` as a request to it carries them: percent
 * encoded, without the fragment.
 */
export function urlPathAndQuery(url: string | URL): string {
  return pathAndQueryOf(parseUrl(url));
}

/**
 * `urlPathAndQuery` of a parsed url. An empty query is one: `fetch`
 * sends `https://example.com/read?` as `/read?`, and the server (and
 * the Rust client) sign that, but `URL.search` is `""` for it as for
 * no query at all. The `?` is then found in the `href`: the path, the
 * query and the credentials of a url have theirs percent encoded, so
 * the first `?` before the fragment (the first `#`) starts the query.
 */
function pathAndQueryOf(url: URL): string {
  if (url.search) return url.pathname + url.search;
  const href = url.href;
  const fragment = href.indexOf("#");
  const beforeFragment = fragment < 0 ? href : href.slice(0, fragment);
  return url.pathname + (beforeFragment.endsWith("?") ? "?" : "");
}

/** The longest host: a name of 253 characters, a trailing dot and a port. */
const MAX_HOST_LEN = 260;

/**
 * Whether `host` has the form a request is signed for and `X-API-HOST`
 * names: what `urlHost` makes of an address, a lowercase `host[:port]`.
 */
export function validHost(host: string): boolean {
  return (
    host.length >= 1 &&
    host.length <= MAX_HOST_LEN &&
    /^[a-z0-9.\-_:[\]]+$/.test(host)
  );
}

/**
 * Whether the server accepts `nonce`: 16 to 64 characters of `A-Z`,
 * `a-z`, `0-9`, `-` and `_` (hex and base64url both fit).
 */
export function validNonce(nonce: string): boolean {
  return /^[A-Za-z0-9_-]{16,64}$/.test(nonce);
}

/** A nonce for a signed request: 16 random bytes as 32 hex characters. */
export function randomNonce(): string {
  const bytes = new Uint8Array(16);
  webCrypto().getRandomValues(bytes);
  return hex(bytes);
}

/** The sha256 of a request body as the signature covers it: lowercase hex. */
export async function bodySha256(body: Uint8Array | string): Promise<string> {
  const bytes = typeof body === "string" ? ENCODER.encode(body) : body;
  return hex(
    new Uint8Array(
      await webCrypto().subtle.digest("SHA-256", bufferSource(bytes)),
    ),
  );
}

/**
 * Whether `request` is one a server could accept: a host as `urlHost`
 * gives it, a method as one is sent, a path and query as a server
 * receives them (visible ASCII, starting with `/`, without a fragment)
 * and a valid nonce. Throws otherwise, so what a client signs by
 * mistake (a url or a key for the host) is an error here rather than
 * a `401`.
 */
export function checkSignedRequest(request: SignedRequest): void {
  if (!validHost(request.host)) {
    throw new Error(
      "Invalid host to sign the request for, expected the lowercase host[:port] of the server address (eg. example.com)",
    );
  }
  // RFC 9110 5.6.2.
  if (!/^[A-Za-z0-9!#$%&'*+\-.^_`|~]+$/.test(request.method)) {
    throw new Error(
      "Invalid method to sign the request for, expected it as it is sent (eg. POST)",
    );
  }
  if (
    !request.pathAndQuery.startsWith("/") ||
    !/^[\x21-\x7e]+$/.test(request.pathAndQuery) ||
    request.pathAndQuery.includes("#")
  ) {
    throw new Error(
      "Invalid path to sign the request for, expected the path and query the server receives (eg. /read?x=1)",
    );
  }
  if (!validNonce(request.nonce)) {
    throw new Error(
      "Invalid nonce, expected 16 to 64 characters of A-Z a-z 0-9 - _",
    );
  }
}

/**
 * The message the Ed25519 signature alone is over (`"ed25519"`): one
 * line each, joined by `\n` without a trailing one.
 *
 * ```text
 * MOGH1-ED25519
 * {host}
 * {method}
 * {pathAndQuery}
 * {timestamp}
 * {nonce}
 * {sha256(body) hex}
 * ```
 */
export async function signedMessage(request: SignedRequest): Promise<string> {
  return [
    SIGNED_REQUEST_VERSION,
    request.host,
    request.method,
    request.pathAndQuery,
    String(request.timestamp),
    request.nonce,
    await bodySha256(request.body),
  ].join("\n");
}

/**
 * The message a request signed with both keys is over (`"hybrid"`): one
 * line each, joined by `\n` without a trailing one. Both signatures are
 * over these bytes, the ML-DSA-65 one with an empty context.
 *
 * ```text
 * MOGH2-ED25519-MLDSA65
 * {publicKey}
 * {postQuantumFingerprint}
 * {host}
 * {method}
 * {pathAndQuery}
 * {timestamp}
 * {nonce}
 * {sha256(body) hex}
 * ```
 *
 * - `publicKey`: the Ed25519 public key (`X-API-PUBLIC-KEY`, base64
 *   spki der).
 * - `postQuantumFingerprint`: the fingerprint of the ML-DSA-65 public
 *   key (`X-API-PQ-PUBLIC-KEY`): the base64 sha256 of its spki der
 *   (`PostQuantumKey.fingerprint`).
 *
 * The keys are signed with the request, so neither signature is one of
 * a request with another key beside it, and the Ed25519 half is no
 * signature of `signedMessage`.
 */
export async function hybridSignedMessage(
  request: SignedRequest,
  publicKey: string,
  postQuantumFingerprint: string,
): Promise<string> {
  return [
    HYBRID_SIGNED_REQUEST_VERSION,
    publicKey,
    postQuantumFingerprint,
    request.host,
    request.method,
    request.pathAndQuery,
    String(request.timestamp),
    request.nonce,
    await bodySha256(request.body),
  ].join("\n");
}

/**
 * The Ed25519 signature of `request` alone (`"ed25519"`): 64 bytes,
 * base64, sent in `X-API-SIGNATURE`. `signRequestHybrid` is the
 * signature requests are sent with where the runtime has ML-DSA-65. A
 * request no server could accept (`checkSignedRequest`) is an error.
 */
export async function signRequest(
  keys: SigningKeys,
  request: SignedRequest,
): Promise<string> {
  checkSignedRequest(request);
  const message = ENCODER.encode(await signedMessage(request));
  const signature = await webCrypto().subtle.sign(
    "Ed25519",
    keys.privateKey,
    message,
  );
  return base64Encode(new Uint8Array(signature));
}

/**
 * The signature of a request signed with both keys (`signRequestHybrid`),
 * with the public keys the server verifies it with.
 */
export type HybridRequestSignature = {
  /** `X-API-PUBLIC-KEY`: the Ed25519 public key, as it is signed. */
  publicKey: string;
  /**
   * `X-API-PQ-PUBLIC-KEY`: the ML-DSA-65 public key (base64 spki der,
   * 2632 characters).
   */
  postQuantumPublicKey: string;
  /**
   * `X-API-SIGNATURE`: the Ed25519 signature followed by the ML-DSA-65
   * signature, 3373 bytes, base64 (4500 characters).
   */
  signature: string;
};

/**
 * The signature of `request` with both keys (`"hybrid"`): an Ed25519
 * and an ML-DSA-65 signature over `hybridSignedMessage`, by the two
 * keys of `keys`. The ML-DSA-65 signature is randomized: it is new
 * every time, also for the same request.
 *
 * Throws where the keys have no ML-DSA-65 key (the runtime's WebCrypto
 * has no ML-DSA-65), and for a request no server could accept
 * (`checkSignedRequest`).
 */
export async function signRequestHybrid(
  keys: SigningKeys,
  request: SignedRequest,
): Promise<HybridRequestSignature> {
  checkSignedRequest(request);
  const postQuantum = keys.postQuantum;
  if (!postQuantum) {
    throw new Error(
      `${NO_ML_DSA}, or sign with the Ed25519 key alone (scheme "ed25519") where the server takes that`,
    );
  }
  const message = ENCODER.encode(
    await hybridSignedMessage(request, keys.publicKey, postQuantum.fingerprint),
  );
  const subtle = webCrypto().subtle;
  const [ed25519, mlDsa] = await Promise.all([
    subtle.sign("Ed25519", keys.privateKey, message),
    subtle.sign(ML_DSA_65, postQuantum.privateKey, message),
  ]);
  if (
    ed25519.byteLength !== ED25519_SIGNATURE_LEN ||
    mlDsa.byteLength !== PQ_SIGNATURE_LEN
  ) {
    throw new Error("Failed to sign the request: unexpected signature length");
  }
  return {
    publicKey: keys.publicKey,
    postQuantumPublicKey: postQuantum.publicKey,
    signature: base64Encode(
      concatBytes(new Uint8Array(ed25519), new Uint8Array(mlDsa)),
    ),
  };
}

/**
 * The scheme a request is signed with: `options.scheme`, or by default
 * `"hybrid"` where the keys have their ML-DSA-65 key, `"ed25519"`
 * otherwise.
 */
export function signatureScheme(
  keys: SigningKeys,
  options?: SignatureOptions,
): SignatureScheme {
  return options?.scheme ?? (keys.postQuantum ? "hybrid" : "ed25519");
}

/**
 * The headers authenticating a request made right now to the server at
 * `host` (`urlHost` of its address, never the address itself), a new
 * timestamp and nonce every call. `pathAndQuery` is the path the server
 * receives (where a proxy in front of it strips a prefix, not the one
 * of the url), and `body` exactly the bytes sent (empty for none).
 *
 * Signed with both keys where the keys have their ML-DSA-65 key
 * (`"hybrid"`): six headers, `X-API-PUBLIC-KEY`, `X-API-PQ-PUBLIC-KEY`,
 * `X-API-HOST`, `X-API-TIMESTAMP`, `X-API-NONCE` and `X-API-SIGNATURE`
 * (about 7.2 KB). With the Ed25519 key alone otherwise (`"ed25519"`):
 * the five without `X-API-PQ-PUBLIC-KEY`. `options.scheme` forces one:
 * `"ed25519"` for a server before mogh_auth 12, `"hybrid"` to fail
 * rather than sign with the Ed25519 key alone.
 *
 * The server only accepts the signature for about a second by default,
 * so make them right before sending, and keep the clock of the client
 * synchronized.
 */
export async function signedRequestHeaders(
  keys: SigningKeys,
  host: string,
  method: string,
  pathAndQuery: string,
  body: Uint8Array | string,
  options?: SignatureOptions,
): Promise<Record<string, string>> {
  const request: SignedRequest = {
    host,
    method,
    pathAndQuery,
    timestamp: Date.now(),
    nonce: randomNonce(),
    body,
  };
  if (signatureScheme(keys, options) === "hybrid") {
    const { publicKey, postQuantumPublicKey, signature } =
      await signRequestHybrid(keys, request);
    return {
      [API_PUBLIC_KEY_HEADER]: publicKey,
      [API_PQ_PUBLIC_KEY_HEADER]: postQuantumPublicKey,
      [API_HOST_HEADER]: host,
      [API_TIMESTAMP_HEADER]: String(request.timestamp),
      [API_NONCE_HEADER]: request.nonce,
      [API_SIGNATURE_HEADER]: signature,
    };
  }
  const signature = await signRequest(keys, request);
  return {
    [API_PUBLIC_KEY_HEADER]: keys.publicKey,
    [API_HOST_HEADER]: host,
    [API_TIMESTAMP_HEADER]: String(request.timestamp),
    [API_NONCE_HEADER]: request.nonce,
    [API_SIGNATURE_HEADER]: signature,
  };
}

/**
 * `signedRequestHeaders` for a `method` request with `body` sent to
 * `url`: signed for the host of the url (`urlHost`) and its path and
 * query, as they are sent. Where a proxy in front of the server strips
 * a prefix of the path, sign the path the server receives with
 * `signedRequestHeaders` (or `requestSigner` with an `address`)
 * instead.
 */
export async function signedRequestHeadersForUrl(
  keys: SigningKeys,
  method: string,
  url: string | URL,
  body: Uint8Array | string,
  options?: SignatureOptions,
): Promise<Record<string, string>> {
  const parsed = parseUrl(url);
  return await signedRequestHeaders(
    keys,
    urlOriginHost(parsed),
    method,
    pathAndQueryOf(parsed),
    body,
    options,
  );
}

/**
 * Signs a request about to be sent: the headers to send it with, made
 * right before each attempt (`fetchSignedJson`). `requestSigner` makes
 * one for a key.
 */
export type RequestSigner = (request: {
  /** The method as it is sent. */
  method: string;
  /** Where the request is sent. */
  url: string;
  /** The body exactly as sent, none for a request without one. */
  body?: Uint8Array | string | undefined;
}) => Promise<Record<string, string>>;

/**
 * A `RequestSigner` signing with `keys`, the key pair of `signingKeys`
 * (or its promise: a key which doesn't parse then rejects every
 * request, nothing else). Every request is signed for the host of its
 * url and its path and query, as they are sent, unless:
 * - `address`: the server's address, which every request url has to
 *   be under: the same origin, and a path at or below the address's.
 *   The request is then signed for the host of the address and the
 *   path after it, the one the server receives where a proxy strips a
 *   prefix (`https://example.com/app` makes a request to
 *   `https://example.com/app/read` sign `/read`). Both are taken as
 *   `fetch` sends them (`/app/x/../read` is `/app/read`, `{` is
 *   `%7B`), not as the text of the url. An address which isn't an
 *   `http(s)` url, carries credentials, or has a query or a fragment,
 *   throws here.
 * - `host`: the host to sign for instead of the url's (or the
 *   address's), one of the hosts the server is configured with: the
 *   server knows itself by another host than the url has.
 * - `headers`: sent along, unsigned, with every request (eg. a client
 *   type the server routes the signer by).
 * - `scheme`: how every request is signed (`SignatureScheme`). Default:
 *   with both keys where the keys have their ML-DSA-65 key (the
 *   runtime's WebCrypto has ML-DSA-65), with the Ed25519 key alone
 *   otherwise. `"ed25519"` for a server before mogh_auth 12.
 */
export function requestSigner(
  keys: SigningKeys | Promise<SigningKeys>,
  options?: {
    address?: string;
    host?: string;
    headers?: Record<string, string>;
    scheme?: SignatureScheme | undefined;
  },
): RequestSigner {
  // The requests await `keys`, and reject with the reason a key doesn't
  // parse. Nobody else has to: until the first of them the rejection
  // would be an unhandled one, which ends a node process.
  Promise.resolve(keys).catch(() => {});
  const addressText = options?.address?.trim();
  const address = addressText ? signerAddress(addressText) : undefined;
  const fixedHost = options?.host ?? address?.host;
  return async ({ method, url, body }) => {
    const pair = await keys;
    const parsed = parseUrl(url);
    let host: string;
    let pathAndQuery: string;
    if (address) {
      const path = parsed.pathname;
      if (
        parsed.origin !== address.origin ||
        (path !== address.prefix && !path.startsWith(address.prefix + "/"))
      ) {
        throw new Error(
          "The request url is not under the address the signer signs for",
        );
      }
      host = fixedHost ?? address.host;
      // The path after the prefix, and the query (an empty one too).
      pathAndQuery =
        (path.slice(address.prefix.length) || "/") +
        pathAndQueryOf(parsed).slice(path.length);
    } else {
      host = fixedHost ?? urlOriginHost(parsed);
      pathAndQuery = pathAndQueryOf(parsed);
    }
    const signed = await signedRequestHeaders(
      pair,
      host,
      method,
      pathAndQuery,
      body ?? "",
      { scheme: options?.scheme },
    );
    return { ...withoutSignatureHeaders(options?.headers), ...signed };
  };
}

/** The headers of a signed request (`signedRequestHeaders`). */
export const SIGNED_REQUEST_HEADERS: readonly string[] = [
  API_PUBLIC_KEY_HEADER,
  API_PQ_PUBLIC_KEY_HEADER,
  API_HOST_HEADER,
  API_TIMESTAMP_HEADER,
  API_NONCE_HEADER,
  API_SIGNATURE_HEADER,
];

/**
 * `headers` without those of a signature (`SIGNED_REQUEST_HEADERS`, in
 * any case), which the signature's own replace: a stray
 * `X-API-PQ-PUBLIC-KEY` would say a request signed with the Ed25519 key
 * alone is signed with both.
 */
export function withoutSignatureHeaders(
  headers: Record<string, string> | undefined,
): Record<string, string> {
  return Object.fromEntries(
    Object.entries(headers ?? {}).filter(
      ([name]) => !SIGNED_REQUEST_HEADERS.includes(name.toLowerCase()),
    ),
  );
}

/**
 * The `address` of a `requestSigner`, parsed as `fetch` parses the
 * urls under it: its origin, the host signed for (`urlHost`), and its
 * path without the trailing `/`, the prefix a proxy in front of the
 * server strips (`""` for none).
 */
function signerAddress(address: string): {
  origin: string;
  host: string;
  prefix: string;
} {
  const parsed = parseUrl(address);
  const host = urlOriginHost(parsed);
  // A `#` anywhere but before the fragment is percent encoded.
  if (pathAndQueryOf(parsed) !== parsed.pathname || parsed.href.includes("#")) {
    throw new Error(
      "The address has a query or a fragment, expected eg. https://example.com/app",
    );
  }
  return {
    origin: parsed.origin,
    host,
    prefix: parsed.pathname.replace(/\/+$/, ""),
  };
}

// ---- The private key forms ----

/**
 * The 32 byte Ed25519 seed of a private key in any of the accepted
 * forms, see `signingKeys`. With `inline`, a raw value has to be
 * exactly 32 bytes.
 */
function parseSeed(privateKey: string, inline: boolean): Uint8Array {
  checkKeyText(privateKey);
  // There may be none at all, which the type can't keep out of plain
  // javascript: an environment variable which isn't set.
  const trimmed = privateKey?.trim();
  if (!trimmed) throw new Error("Private key is empty");
  // pem rfc7468 (openssl)
  if (trimmed.startsWith("-----BEGIN")) {
    return seedOfDer(pemBody(trimmed), inline);
  }
  if (looksLikeAPath(privateKey)) {
    throw new Error(
      `The private key looks like a file path, which would be taken for the key itself: ${INLINE_KEY_FORMS}`,
    );
  }
  // Raw input is used exactly as given (its UTF-8 bytes), so a key
  // keeps deriving the same public key however it is passed.
  const bytes = ENCODER.encode(privateKey);
  let raw: boolean;
  if (inline) {
    if (bytes.length < 32) {
      throw new Error(
        `The private key is shorter than 32 bytes: ${INLINE_KEY_FORMS}. A shorter raw value would be used as the key itself, which anybody can find from the public key: generate a key, or keep it in a key file`,
      );
    }
    raw = bytes.length === 32;
  } else {
    raw = bytes.length <= 32;
  }
  if (raw) {
    const seed = new Uint8Array(32);
    seed.set(bytes);
    checkSeed(seed);
    return seed;
  }
  // base64 der
  let der: Uint8Array;
  try {
    der = base64Decode(trimmed);
  } catch {
    throw new Error(
      inline ? `Invalid private key: ${INLINE_KEY_FORMS}` : NOT_A_PRIVATE_KEY,
    );
  }
  return seedOfDer(der, inline);
}

/**
 * Refuses a private key which is no string, which the type can't keep
 * out of plain javascript, saying what to pass. Most likely bytes: a
 * key file read without an encoding (a `Buffer`), on which `trim`
 * would fail with a reason that tells nothing. They are not decoded
 * here: their encoding is for whoever read them to know. None at all
 * (`undefined`, `null`) passes: it is an empty key, which
 * `signingKeys` refuses as such and which reads like no path
 * (`looksLikeAPath`).
 */
function checkKeyText(privateKey: unknown): void {
  if (typeof privateKey === "string" || privateKey == null) return;
  const given =
    ArrayBuffer.isView(privateKey) || privateKey instanceof ArrayBuffer
      ? 'bytes: read the key file as text, eg. readFileSync(path, "utf8")'
      : typeof privateKey === "object"
        ? "an object"
        : `a ${typeof privateKey}`;
  throw new TypeError(
    `The private key must be a string (pkcs8 pem, base64 der, or a raw key), not ${given}`,
  );
}

/** The base64 body of a pem, decoded. */
function pemBody(pem: string): Uint8Array {
  const lines = pem.split(/\r?\n/).map((line) => line.trim());
  const begin = lines[0]?.match(/^-----BEGIN ([^-]+)-----$/);
  const end = lines[lines.length - 1]?.match(/^-----END ([^-]+)-----$/);
  if (!begin || !end || begin[1] !== end[1]) {
    throw new Error(
      "Failed to get der from pem: expected a -----BEGIN PRIVATE KEY----- / -----END PRIVATE KEY----- pair",
    );
  }
  if (begin[1] !== "PRIVATE KEY") {
    throw new Error(
      `Failed to get der from pem: expected a PRIVATE KEY (pkcs8), not ${begin[1]}`,
    );
  }
  try {
    return base64Decode(lines.slice(1, -1).join(""));
  } catch {
    throw new Error("Failed to get der from pem: the body is not base64");
  }
}

/**
 * The seed of a pkcs8 PrivateKeyInfo (der): v1 or v2 (whose attributes
 * and public key are skipped). A key of another algorithm is refused,
 * naming X25519 when it is that.
 */
function seedOfDer(der: Uint8Array, inline: boolean): Uint8Array {
  const invalid = (reason: string) =>
    new Error(
      `${inline ? `Invalid private key: ${INLINE_KEY_FORMS}` : NOT_A_PRIVATE_KEY} (${reason})`,
    );
  try {
    const info = readTlv(der, 0);
    if (info.tag !== 0x30) throw new Error("not a PrivateKeyInfo");
    const version = readTlv(der, info.start);
    if (version.tag !== 0x02) throw new Error("no version");
    const algorithm = readTlv(der, version.end);
    if (algorithm.tag !== 0x30) throw new Error("no algorithm");
    const oid = readTlv(der, algorithm.start);
    if (oid.tag !== 0x06) throw new Error("no algorithm oid");
    const oidBytes = Array.from(der.subarray(oid.start, oid.end));
    if (sameBytes(oidBytes, X25519_OID)) {
      throw new WrongKeyAlgorithm();
    }
    if (!sameBytes(oidBytes, ED25519_OID)) {
      throw new Error("not an Ed25519 key");
    }
    const privateKey = readTlv(der, algorithm.end);
    if (privateKey.tag !== 0x04) throw new Error("no private key");
    const curvePrivateKey = readTlv(der, privateKey.start);
    if (curvePrivateKey.tag !== 0x04 || curvePrivateKey.end > privateKey.end) {
      throw new Error("no curve private key");
    }
    const seed = der.slice(curvePrivateKey.start, curvePrivateKey.end);
    if (seed.length !== 32) {
      throw new Error(
        `raw private key length should be 32, got ${seed.length}`,
      );
    }
    checkSeed(seed);
    return seed;
  } catch (e) {
    if (e instanceof WrongKeyAlgorithm) throw e;
    throw invalid(e instanceof Error ? e.message : String(e));
  }
}

/** A pkcs8 key of the other algorithm: its own error says more. */
class WrongKeyAlgorithm extends Error {
  constructor() {
    super(
      "The private key is an X25519 key, requests are signed with an Ed25519 key",
    );
    this.name = "WrongKeyAlgorithm";
  }
}

/** Refuses the all zero seed, which empty or zero input produces. */
function checkSeed(seed: Uint8Array): void {
  let bits = 0;
  for (const byte of seed) bits |= byte;
  if (bits === 0) {
    throw new Error("Private key is all zero, a publicly known key");
  }
}

/** One der TLV at `offset`: its tag and the bounds of its contents. */
function readTlv(
  bytes: Uint8Array,
  offset: number,
): { tag: number; start: number; end: number } {
  if (offset + 2 > bytes.length) throw new Error("truncated der");
  const tag = bytes[offset]!;
  let length = bytes[offset + 1]!;
  let start = offset + 2;
  if (length & 0x80) {
    const lengthBytes = length & 0x7f;
    if (
      lengthBytes === 0 ||
      lengthBytes > 4 ||
      start + lengthBytes > bytes.length
    ) {
      throw new Error("invalid der length");
    }
    length = 0;
    for (let i = 0; i < lengthBytes; i++) {
      length = length * 256 + bytes[start + i]!;
    }
    start += lengthBytes;
  }
  const end = start + length;
  if (end > bytes.length) throw new Error("truncated der");
  return { tag, start, end };
}

/**
 * Whether `privateKey` reads like the path of a key file, which is
 * refused as a key: `file:` specs, relative paths, Windows drives, a
 * key file's ending, and an absolute path which doesn't read as random
 * base64 (as a raw key's length of it does, bar one in thousands).
 *
 * A value which is no string (in plain javascript: a `Buffer`, as a
 * key file read without an encoding gives) throws the `TypeError` of
 * `signingKeys`, saying to pass the text: bytes are no text which
 * reads like a path or not, and `false` would send them on to where
 * they fail later with less of a reason. None at all (`undefined`,
 * `null`) is an empty key, as `signingKeys` takes it: no path.
 */
export function looksLikeAPath(privateKey: string): boolean {
  checkKeyText(privateKey);
  // An environment variable which isn't set, in plain javascript.
  const spec = (privateKey ?? "").trim();
  const prefix = spec.slice(0, 5).toLowerCase() === "file:";
  const relative = ["./", "../", "~/", ".\\", "..\\", "~\\"].some((start) =>
    spec.startsWith(start),
  );
  const drive = /^[A-Za-z]:[\\/]/.test(spec);
  const ending = [".key", ".pem", ".der", ".pk8", ".p8", ".priv"].some(
    (end) => spec.length > end.length && spec.toLowerCase().endsWith(end),
  );
  const random = () =>
    spec.length % 4 === 0 &&
    isBase64(spec) &&
    /[A-Z]/.test(spec) &&
    /[a-z]/.test(spec) &&
    /[0-9]/.test(spec);
  return (
    prefix || relative || drive || ending || (spec.startsWith("/") && !random())
  );
}

// ---- Bytes ----

function webCrypto(): Crypto {
  const c = globalThis.crypto;
  if (!c?.subtle) {
    throw new Error(
      "WebCrypto (crypto.subtle) is not available: signed requests need it",
    );
  }
  return c;
}

function hexBytes(hexString: string): Uint8Array {
  const bytes = new Uint8Array(hexString.length / 2);
  for (let i = 0; i < bytes.length; i++) {
    bytes[i] = parseInt(hexString.slice(i * 2, i * 2 + 2), 16);
  }
  return bytes;
}

function hex(bytes: Uint8Array): string {
  let out = "";
  for (const byte of bytes) out += byte.toString(16).padStart(2, "0");
  return out;
}

/**
 * `bytes` as WebCrypto takes them: a view over a plain `ArrayBuffer`
 * (copied when it is over a shared one).
 */
function bufferSource(bytes: Uint8Array): Uint8Array<ArrayBuffer> {
  return bytes.buffer instanceof ArrayBuffer
    ? (bytes as Uint8Array<ArrayBuffer>)
    : new Uint8Array(bytes);
}

function concatBytes(...parts: Uint8Array[]): Uint8Array<ArrayBuffer> {
  const out = new Uint8Array(parts.reduce((n, part) => n + part.length, 0));
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.length;
  }
  return out;
}

function sameBytes(a: number[], b: number[]): boolean {
  return a.length === b.length && a.every((byte, i) => byte === b[i]);
}

/** Standard base64, padded, no whitespace: what the server encodes and takes. */
function isBase64(value: string): boolean {
  return /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(
    value,
  );
}

function base64Decode(value: string): Uint8Array {
  if (!isBase64(value)) throw new Error("not base64");
  const binary = atob(value);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
  return bytes;
}

function base64UrlDecode(value: string): Uint8Array {
  const standard = value.replace(/-/g, "+").replace(/_/g, "/");
  return base64Decode(standard + "=".repeat((4 - (standard.length % 4)) % 4));
}

function base64Encode(bytes: Uint8Array): string {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary);
}
