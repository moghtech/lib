// What a UI knows about signing keys (Ed25519 key pairs a user signs
// requests with, mogh_auth's signed requests): telling public keys
// apart in a table, and checking a pasted public key before it is
// sent. No React: the node tests load this file directly.
//
// A public key can come with the fingerprint of the key's post-quantum
// key (its ML-DSA-65 key, derived from the private key):
// `<public key>.<fingerprint>`, as the client holding the private key
// prints it. Registered so, the key is enrolled from the start. What
// that changes for its requests depends on a setting of the server, so
// no text here says it.

/** The base64 SPKI DER header of every Ed25519 public key (the
 * algorithm identifier and the bit string header): the 32 key
 * bytes follow it. Core takes and lists signing keys in this form
 * (`openssl pkey -pubout` prints it inside a PEM). */
export const ED25519_SPKI_PREFIX = "MCowBQYDK2VwAyEA";

/** The same header of an X25519 public key (a key agreement key,
 * eg. of a mutual TLS style pairing), which a server refuses:
 * requests are signed with Ed25519 keys. */
export const X25519_SPKI_PREFIX = "MCowBQYDK2VuAyEA";

/** What separates a public key from the fingerprint of its
 * post-quantum key (`<public key>.<fingerprint>`): no base64
 * character, nor one of a PEM. */
export const HYBRID_SEPARATOR = ".";

/** The length of the fingerprint of a post-quantum key: the base64
 * of its 32 byte SHA-256. */
export const POST_QUANTUM_FINGERPRINT_LENGTH = 44;

/** A public key as it was pasted or stored, split at the last
 * [HYBRID_SEPARATOR] as the server splits it: the public key (base64
 * SPKI, or PEM) and the fingerprint of its post-quantum key, which is
 * `undefined` for a public key alone. Both trimmed. */
export function splitHybridPublicKey(value: string): {
  publicKey: string;
  fingerprint: string | undefined;
} {
  const trimmed = value.trim();
  const at = trimmed.lastIndexOf(HYBRID_SEPARATOR);
  if (at < 0) return { publicKey: trimmed, fingerprint: undefined };
  return {
    publicKey: trimmed.slice(0, at).trim(),
    fingerprint: trimmed.slice(at + 1).trim(),
  };
}

/** The SHA-256 of no input at all, in base64. No key has it: it is
 * what a command making the fingerprint prints when the step making
 * the post-quantum key failed and handed on nothing (an OpenSSL
 * before 3.5 has no ML-DSA-65). The server refuses it, as registered
 * it would lock its key out. */
export const FINGERPRINT_OF_NOTHING =
  "47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=";

/** What [publicKeyError] says of [FINGERPRINT_OF_NOTHING]. The public
 * key alone is offered with the condition, as in [FINGERPRINT_HINT]:
 * a server which requires post-quantum signatures refuses a key
 * without its post-quantum key, and the form doesn't know the
 * server's setting. */
export const FINGERPRINT_OF_NOTHING_HINT =
  "This fingerprint is the SHA-256 of nothing, which a command prints when the step making the post-quantum key failed before it (OpenSSL has ML-DSA-65 from version 3.5 on): no key has it. Make it again where that step works, or paste the public key alone if the server does not require post-quantum signatures";

/** Whether `fingerprint` has the form of the fingerprint of a
 * post-quantum key: 32 bytes in canonical (padded, standard) base64,
 * 44 characters, as the server parses it. The server refuses
 * [FINGERPRINT_OF_NOTHING] too, and so does this. */
export function isPostQuantumFingerprint(fingerprint: string): boolean {
  if (fingerprint === FINGERPRINT_OF_NOTHING) return false;
  if (!/^[A-Za-z0-9+/]{43}=$/.test(fingerprint)) return false;
  try {
    // The last character holds 2 bits of padding, which have to be 0.
    return btoa(atob(fingerprint)) === fingerprint;
  } catch {
    return false;
  }
}

/** An excerpt of a public key telling signing keys apart in a
 * table. Every Ed25519 key shares its first 16 characters (the SPKI
 * header), so the excerpt skips them. A key of another algorithm
 * keeps its header, and so stands apart. Of a key given with the
 * fingerprint of its post-quantum key, the excerpt is of the public
 * key. */
export function publicKeyExcerpt(publicKey: string, length = 12): string {
  const classical = publicKey.includes(HYBRID_SEPARATOR)
    ? splitHybridPublicKey(publicKey).publicKey
    : publicKey;
  const key = classical.startsWith(ED25519_SPKI_PREFIX)
    ? classical.slice(ED25519_SPKI_PREFIX.length)
    : classical;
  const lead = key === classical ? "" : "…";
  return key.length > length
    ? `${lead}${key.slice(0, length)}…`
    : `${lead}${key}`;
}

/** Whether `value` is a private key: a PEM `PRIVATE KEY`, or base64
 * PKCS#8 DER (a sequence opening with its version integer, where a
 * public key's SPKI opens with the algorithm sequence). */
export function isPrivateKey(value: string): boolean {
  const trimmed = value.trim();
  if (/-----BEGIN [A-Z ]*PRIVATE KEY-----/.test(trimmed)) return true;
  if (trimmed.startsWith("-----BEGIN")) return false;
  let der: string;
  try {
    der = atob(trimmed);
  } catch {
    return false;
  }
  return (
    der.length > 3 && der.charCodeAt(0) === 0x30 && der.charCodeAt(2) === 0x02
  );
}

/** The line a PEM public key (SPKI) opens with. */
const PEM_PUBLIC_KEY = "-----BEGIN PUBLIC KEY-----";

/** A pasted public key as it is sent to Core: the base64 SPKI,
 * followed by `.` and the fingerprint of its post-quantum key when
 * it was given with one. A PEM is reduced to its body, also one
 * whose line breaks were lost (a `.pub` file pasted into a single
 * line field). */
export function publicKeyValue(value: string): string {
  const { publicKey, fingerprint } = splitHybridPublicKey(value);
  const spki = publicKey.startsWith(PEM_PUBLIC_KEY)
    ? publicKey
        .slice(PEM_PUBLIC_KEY.length)
        .split("-----END")[0]
        .replace(/\s+/g, "")
    : publicKey;
  return fingerprint === undefined
    ? spki
    : `${spki}${HYBRID_SEPARATOR}${fingerprint}`;
}

/** What [publicKeyError] tells about a key which can't be used:
 * who holds the private key of a pair, and so what to do. */
export interface PublicKeyHints {
  /** A private key was pasted in place of the public key. */
  privateKey: string;
  /** An X25519 key was pasted: signing keys are Ed25519 keys. */
  x25519: string;
  /** What follows the public key is not the fingerprint of a
   * post-quantum key. Default: [FINGERPRINT_HINT]. */
  fingerprint?: string;
}

/** How a public key comes with the fingerprint of its post-quantum
 * key, for a form's description of its public key field: a short
 * sentence which reads well after others. */
export const PUBLIC_KEY_FINGERPRINT_DESCRIPTION = `To add its post-quantum key: <public key>${HYBRID_SEPARATOR}<fingerprint>.`;

/** The default of [PublicKeyHints.fingerprint]. The public key alone
 * is offered with the condition: a server which requires post-quantum
 * signatures refuses a key without its post-quantum key, and the form
 * doesn't know the server's setting. */
export const FINGERPRINT_HINT = `After the public key and a "." comes the fingerprint of its post-quantum key: ${POST_QUANTUM_FINGERPRINT_LENGTH} characters of base64. Paste it as the client holding the private key prints it (it is derived from the private key: the public key can't tell it), or the public key alone if the server does not require post-quantum signatures`;

/** The hints of a user's own signing key, whose pair the user
 * generates with openssl into `keyFile` (eg. `komodo.key`). */
export function publicKeyHints(keyFile: string): PublicKeyHints {
  return {
    privateKey: `This is a private key, which never leaves your machine. Paste its public key: openssl pkey -in ${keyFile} -pubout`,
    x25519: `This is an X25519 key: signing keys are Ed25519 keys. Generate a new pair: openssl genpkey -algorithm ed25519 -out ${keyFile}`,
    fingerprint: FINGERPRINT_HINT,
  };
}

/** A form's check of a pasted public key: `null` when it can be
 * sent, as [publicKeyValue] (empty is for the form to decide: a
 * signing key form may have Core generate the pair). A private key
 * is refused before it leaves the browser, and so is anything which
 * can't be an Ed25519 public key (a short value could be a raw
 * private key). An X25519 key is refused saying so, with the app's
 * `hints` on what to do. The public key may be followed by `.` and
 * the fingerprint of its post-quantum key ([splitHybridPublicKey]),
 * which is refused unless it has the form of one
 * ([isPostQuantumFingerprint]), the SHA-256 of nothing saying so
 * ([FINGERPRINT_OF_NOTHING_HINT]). Core validates the rest. */
export function publicKeyError(
  value: string,
  hints: PublicKeyHints = publicKeyHints("signing.key"),
): string | null {
  const trimmed = value.trim();
  if (!trimmed) return null;
  const { publicKey, fingerprint } = splitHybridPublicKey(trimmed);
  if (isPrivateKey(trimmed) || isPrivateKey(publicKey)) {
    return hints.privateKey;
  }
  if (
    publicKey.startsWith("-----BEGIN") &&
    !publicKey.startsWith(PEM_PUBLIC_KEY)
  ) {
    return "Expected a PEM PUBLIC KEY";
  }
  // The base64 SPKI: the body of a PEM, or the value itself.
  const spki = publicKeyValue(publicKey);
  if (spki.startsWith(X25519_SPKI_PREFIX)) return hints.x25519;
  if (
    !spki.startsWith(ED25519_SPKI_PREFIX) ||
    spki.includes(HYBRID_SEPARATOR)
  ) {
    return `Not an Ed25519 public key: base64 SPKI starts with ${ED25519_SPKI_PREFIX}, or paste the PEM`;
  }
  if (fingerprint === FINGERPRINT_OF_NOTHING) {
    return FINGERPRINT_OF_NOTHING_HINT;
  }
  if (fingerprint !== undefined && !isPostQuantumFingerprint(fingerprint)) {
    return hints.fingerprint ?? FINGERPRINT_HINT;
  }
  return null;
}
