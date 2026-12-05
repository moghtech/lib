import assert from "node:assert/strict";
import { createHash, createPublicKey, verify as nodeVerify } from "node:crypto";
import { readFileSync } from "node:fs";
import http from "node:http";
import { afterEach, describe, it } from "node:test";
import { setLocalStorage } from "./helpers.mjs";

// Like node without `--localstorage-file`, minus the warning.
setLocalStorage({ value: undefined });

const {
  API_HOST_HEADER,
  API_NONCE_HEADER,
  API_PQ_PUBLIC_KEY_HEADER,
  API_PUBLIC_KEY_HEADER,
  API_SIGNATURE_HEADER,
  API_TIMESTAMP_HEADER,
  HYBRID_SIGNED_REQUEST_VERSION,
  MoghAuthClient,
  OTHER_CREDENTIALS,
  POST_QUANTUM_SIGNATURE_REQUIRED,
  SIGNED_AT_ANOTHER_TIME,
  SIGNED_REQUEST_HEADERS,
  SIGNED_REQUEST_VERSION,
  checkSignedRequest,
  credentialHeaders,
  credentialSigner,
  fetchSignedJson,
  generateSigningKey,
  hybridPublicKey,
  hybridSignedMessage,
  looksLikeAPath,
  postQuantumSignaturesSupported,
  randomNonce,
  requestSigner,
  signRequest,
  signRequestHybrid,
  signatureScheme,
  signedMessage,
  signedRequestHeaders,
  signedRequestHeadersForUrl,
  signingKeys,
  urlHost,
  urlPathAndQuery,
  validHost,
  validNonce,
} = await import("../dist/lib.js");

// The example key of RFC 8410: any other implementation of the
// signature (mogh_auth_client's Rust `test_signature_vector`, the
// Terraform provider's Go signer, `openssl pkeyutl -sign -rawin` over
// the message) comes out the same.
const VECTOR_PRIVATE =
  "MC4CAQAwBQYDK2VwBCIEINTuctv5E1hK1bbY8fdp+K06/nwoy/HU++CXqI9EdVhC";
const VECTOR_PUBLIC =
  "MCowBQYDK2VwAyEAGb9ECWmEzf6FQbrBZ9w7lshQhqowtrbLDFw4rXAxZuE=";
const VECTOR_SIGNATURE =
  "6bjRdFlvAuIZdoF5TkwRxSbdaW4hlMGmr2/b8EA7kJk8kvlXlG/dCfaJv7BdFs25rxNJNvRIrlcl7/S7YuRcAg==";
const VECTOR_BODY = '{"type":"GetUserId","params":{}}';
const NONCE = "0123456789abcdef0123456789abcdef";
/** sha256 of empty input. */
const EMPTY_SHA256 =
  "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

/**
 * The ML-DSA-65 key of the RFC 8410 key: the fingerprint of its spki
 * der, as mogh_pki derives it (`crates/pki/README.md`), and the public
 * key followed by it, as its key CLI prints the public key.
 */
const VECTOR_FINGERPRINT = "LGZTg0UHCkNViPgfYef7dxuKnwTCAN2hye+H65uG+LM=";
const VECTOR_HYBRID_PUBLIC = `${VECTOR_PUBLIC}.${VECTOR_FINGERPRINT}`;
/** The request of the Rust client's `test_hybrid_signature_vector`. */
const VECTOR_REQUEST = {
  host: "example.com",
  method: "POST",
  pathAndQuery: "/read?x=1",
  timestamp: 1718000000000,
  nonce: NONCE,
  body: VECTOR_BODY,
};
/** The hybrid message of `VECTOR_REQUEST`, as the Rust client spells it. */
const VECTOR_HYBRID_MESSAGE = [
  "MOGH2-ED25519-MLDSA65",
  VECTOR_PUBLIC,
  VECTOR_FINGERPRINT,
  "example.com",
  "POST",
  "/read?x=1",
  "1718000000000",
  NONCE,
  "1063e6f54ccbb0c3e238533021c0952c1cd6c646f177a3bd44b396d640d8a0d8",
].join("\n");
/**
 * Signatures of `VECTOR_REQUEST` by other implementations, kept with
 * the Rust client: the Ed25519 half by openssl, the ML-DSA-65 half by
 * Go (`crypto/mldsa`) and by WebCrypto.
 */
const VECTORS = new URL("../../rs/src/vectors/", import.meta.url);
const HYBRID_VECTORS = Object.fromEntries(
  ["go", "webcrypto"].map((name) => [
    name,
    readFileSync(new URL(`hybrid_request.${name}.b64`, VECTORS), "utf8").trim(),
  ]),
);

/** A public key (base64 spki der) as node:crypto takes it. */
function spki(publicKey) {
  return createPublicKey({
    key: Buffer.from(publicKey, "base64"),
    format: "der",
    type: "spki",
  });
}

/**
 * Whether `signature` (base64, or bytes) is `publicKey`'s (base64
 * spki, Ed25519 or ML-DSA-65) over `message`: node:crypto's
 * implementation, not the client's.
 */
function verifies(publicKey, message, signature) {
  return nodeVerify(
    null,
    Buffer.from(message),
    spki(publicKey),
    typeof signature === "string"
      ? Buffer.from(signature, "base64")
      : signature,
  );
}

/** The base64 sha256 of an ML-DSA-65 public key's spki der. */
function fingerprintOf(postQuantumPublicKey) {
  return createHash("sha256")
    .update(Buffer.from(postQuantumPublicKey, "base64"))
    .digest("base64");
}

/** The request the headers of a signed request were made for. */
function requestOf(headers, method, pathAndQuery, body) {
  return {
    host: headers[API_HOST_HEADER],
    method,
    pathAndQuery,
    timestamp: Number(headers[API_TIMESTAMP_HEADER]),
    nonce: headers[API_NONCE_HEADER],
    body,
  };
}

/** The message the five headers of a request sign, as a server rebuilds it. */
async function messageOf(headers, method, pathAndQuery, body) {
  return await signedMessage(requestOf(headers, method, pathAndQuery, body));
}

/**
 * Whether the headers of a signed request verify as a server verifies
 * them, for a `method` request of `body` to `pathAndQuery`, signed by
 * `publicKey`: with `X-API-PQ-PUBLIC-KEY`, both halves of the
 * signature over the hybrid message (and the ML-DSA-65 key is the one
 * of the key, `fingerprint`); without it, the Ed25519 signature over
 * the message of the Ed25519 key alone.
 */
async function verifiesHeaders(
  headers,
  method,
  pathAndQuery,
  body,
  { publicKey = VECTOR_PUBLIC, fingerprint = VECTOR_FINGERPRINT } = {},
) {
  if (headers[API_PUBLIC_KEY_HEADER] !== publicKey) return false;
  const request = requestOf(headers, method, pathAndQuery, body);
  const postQuantum = headers[API_PQ_PUBLIC_KEY_HEADER];
  if (postQuantum === undefined) {
    return verifies(
      publicKey,
      await signedMessage(request),
      headers[API_SIGNATURE_HEADER],
    );
  }
  if (fingerprintOf(postQuantum) !== fingerprint) return false;
  const signature = Buffer.from(headers[API_SIGNATURE_HEADER], "base64");
  if (signature.length !== 64 + 3309) return false;
  const message = await hybridSignedMessage(request, publicKey, fingerprint);
  return (
    verifies(publicKey, message, signature.subarray(0, 64)) &&
    verifies(postQuantum, message, signature.subarray(64))
  );
}

/** `der` as a pem of `label`, 64 characters a line. */
function pem(label, der) {
  const lines = der
    .toString("base64")
    .match(/.{1,64}/g)
    .join("\n");
  return `-----BEGIN ${label}-----\n${lines}\n-----END ${label}-----\n`;
}

const realFetch = globalThis.fetch;
/** The requests sent. */
let sent = [];

/** Answer each `fetch` with the next of `responses` (a function of the request, or a `Response`). */
function mockFetch(...responses) {
  sent = [];
  globalThis.fetch = async (input, init) => {
    sent.push({ input, init });
    const next = responses.shift();
    if (!next) throw new Error("unexpected request");
    return typeof next === "function" ? next(input, init) : next;
  };
}

afterEach(() => {
  globalThis.fetch = realFetch;
});

async function rejection(promise) {
  try {
    await promise;
  } catch (e) {
    return e;
  }
  assert.fail("expected the request to fail");
}

/**
 * A local http server answering with `handle(req, res)`, and the
 * requests it received. A response `handle` holds open is cut when
 * the test ends.
 */
async function serve(t, handle) {
  const received = [];
  const server = http.createServer(async (req, res) => {
    let body = "";
    for await (const chunk of req) body += chunk;
    received.push({
      method: req.method,
      url: req.url,
      headers: req.headers,
      body,
    });
    handle(req, res);
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  t.after(() => {
    server.closeAllConnections();
    server.close();
  });
  return { url: `http://127.0.0.1:${server.address().port}`, received };
}

describe("the signature", () => {
  it("reproduces the cross-language vector", async () => {
    const keys = await signingKeys(VECTOR_PRIVATE);
    assert.equal(keys.publicKey, VECTOR_PUBLIC);
    const request = {
      host: "example.com",
      method: "POST",
      pathAndQuery: "/read?x=1",
      timestamp: 1718000000000,
      nonce: NONCE,
      body: VECTOR_BODY,
    };
    assert.equal(
      await signedMessage(request),
      `${SIGNED_REQUEST_VERSION}\nexample.com\nPOST\n/read?x=1\n1718000000000\n${NONCE}\n1063e6f54ccbb0c3e238533021c0952c1cd6c646f177a3bd44b396d640d8a0d8`,
    );
    assert.equal(SIGNED_REQUEST_VERSION, "MOGH1-ED25519");
    assert.equal(await signRequest(keys, request), VECTOR_SIGNATURE);
    // Bytes sign the same as the string.
    assert.equal(
      await signRequest(keys, { ...request, body: Buffer.from(VECTOR_BODY) }),
      VECTOR_SIGNATURE,
    );
  });

  it("keeps the message format stable", async () => {
    // The cases of signature.rs `test_message_format_is_stable`: the
    // server builds the same string to verify the signature.
    const request = (method, pathAndQuery, body) => ({
      host: "example.com",
      method,
      pathAndQuery,
      timestamp: 1234,
      nonce: NONCE,
      body,
    });
    assert.equal(
      await signedMessage(request("POST", "/auth/manage?x=1", "")),
      `MOGH1-ED25519\nexample.com\nPOST\n/auth/manage?x=1\n1234\n${NONCE}\n${EMPTY_SHA256}`,
    );
    assert.equal(
      await signedMessage(request("POST", "/read", "{}")),
      `MOGH1-ED25519\nexample.com\nPOST\n/read\n1234\n${NONCE}\n44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a`,
    );
    // Every field is signed as it is given: methods are case sensitive.
    assert.notEqual(
      await signedMessage(request("post", "/read", "{}")),
      await signedMessage(request("POST", "/read", "{}")),
    );
  });

  it("refuses a request no server could accept", async () => {
    const ok = {
      host: "example.com",
      method: "POST",
      pathAndQuery: "/read?x=1",
      timestamp: 1234,
      nonce: NONCE,
      body: "",
    };
    checkSignedRequest(ok);
    for (const [change, reason] of [
      [{ host: "Example.com" }, /Invalid host/],
      [{ host: "https://example.com" }, /Invalid host/],
      [{ host: "" }, /Invalid host/],
      [{ method: "" }, /Invalid method/],
      [{ method: "PO ST" }, /Invalid method/],
      [{ pathAndQuery: "read" }, /Invalid path/],
      [{ pathAndQuery: "/read#x" }, /Invalid path/],
      [{ pathAndQuery: "/read x" }, /Invalid path/],
      [{ nonce: "short" }, /Invalid nonce/],
      [{ nonce: "0123456789abcdef!" }, /Invalid nonce/],
    ]) {
      assert.throws(() => checkSignedRequest({ ...ok, ...change }), reason);
    }
    const keys = await signingKeys(VECTOR_PRIVATE);
    await assert.rejects(
      signRequest(keys, { ...ok, host: "Example.com" }),
      /Invalid host/,
    );
  });
});

describe("the signature with both keys", () => {
  it("derives the ML-DSA-65 key of a signing key as mogh_pki does", async () => {
    assert.equal(await postQuantumSignaturesSupported(), true);
    const keys = await signingKeys(VECTOR_PRIVATE);
    const { postQuantum } = keys;
    assert.ok(postQuantum);
    // The check values of crates/pki/README.md.
    assert.equal(postQuantum.fingerprint, VECTOR_FINGERPRINT);
    assert.equal(fingerprintOf(postQuantum.publicKey), VECTOR_FINGERPRINT);
    assert.equal(postQuantum.publicKey.length, 2632);
    assert.equal(Buffer.from(postQuantum.publicKey, "base64").length, 1974);
    assert.equal(spki(postQuantum.publicKey).asymmetricKeyType, "ml-dsa-65");
    assert.equal(postQuantum.privateKey.extractable, false);
    assert.deepEqual(postQuantum.privateKey.usages, ["sign"]);
    assert.equal(postQuantum.privateKey.algorithm.name, "ML-DSA-65");
    // What to register the key with, as mogh_pki's key CLI prints it.
    assert.equal(hybridPublicKey(keys), VECTOR_HYBRID_PUBLIC);
    assert.equal(VECTOR_HYBRID_PUBLIC.length, 105);
    // Every form of the key derives the same.
    const pemKeys = await signingKeys(
      pem("PRIVATE KEY", Buffer.from(VECTOR_PRIVATE, "base64")),
    );
    assert.equal(pemKeys.postQuantum.publicKey, postQuantum.publicKey);
  });

  it("spells the message as the Rust client does", async () => {
    assert.equal(HYBRID_SIGNED_REQUEST_VERSION, "MOGH2-ED25519-MLDSA65");
    const message = await hybridSignedMessage(
      VECTOR_REQUEST,
      VECTOR_PUBLIC,
      VECTOR_FINGERPRINT,
    );
    assert.equal(message, VECTOR_HYBRID_MESSAGE);
    assert.equal(message.split("\n").length, 9);
    // The rest is the request as the Ed25519 signature alone covers
    // it, under another first line.
    const classical = await signedMessage(VECTOR_REQUEST);
    assert.deepEqual(
      message.split("\n").slice(3),
      classical.split("\n").slice(1),
    );
    // The cases of signature.rs `test_hybrid_message_format_is_stable`.
    assert.equal(
      await hybridSignedMessage(
        {
          host: "example.com",
          method: "POST",
          pathAndQuery: "/auth/manage?x=1",
          timestamp: 1234,
          nonce: NONCE,
          body: "",
        },
        VECTOR_PUBLIC,
        VECTOR_FINGERPRINT,
      ),
      `MOGH2-ED25519-MLDSA65\n${VECTOR_PUBLIC}\n${VECTOR_FINGERPRINT}\nexample.com\nPOST\n/auth/manage?x=1\n1234\n${NONCE}\n${EMPTY_SHA256}`,
    );
  });

  it("verifies the signatures of Go and WebCrypto, and makes one which verifies", async () => {
    const keys = await signingKeys(VECTOR_PRIVATE);
    const ours = await signRequestHybrid(keys, VECTOR_REQUEST);
    assert.equal(ours.publicKey, VECTOR_PUBLIC);
    assert.equal(ours.postQuantumPublicKey, keys.postQuantum.publicKey);
    // The Ed25519 half is the same from every implementation: 64 bytes,
    // 85 characters and a third.
    const ed25519 = Buffer.from(
      await signRequest(keys, VECTOR_REQUEST),
      "base64",
    );
    assert.equal(ed25519.toString("base64"), VECTOR_SIGNATURE);
    for (const [name, signature] of [
      ["ours", ours.signature],
      ...Object.entries(HYBRID_VECTORS),
    ]) {
      assert.equal(signature.length, 4500, name);
      const bytes = Buffer.from(signature, "base64");
      assert.equal(bytes.length, 3373, name);
      // The two halves verify on their own, with node:crypto, over the
      // same message.
      assert.ok(
        verifies(VECTOR_PUBLIC, VECTOR_HYBRID_MESSAGE, bytes.subarray(0, 64)),
        name,
      );
      assert.ok(
        verifies(
          ours.postQuantumPublicKey,
          VECTOR_HYBRID_MESSAGE,
          bytes.subarray(64),
        ),
        name,
      );
      // Neither half is a signature of the Ed25519 message alone, nor
      // of another request.
      assert.ok(
        !verifies(
          VECTOR_PUBLIC,
          await signedMessage(VECTOR_REQUEST),
          bytes.subarray(0, 64),
        ),
        name,
      );
      assert.ok(
        !verifies(
          ours.postQuantumPublicKey,
          await hybridSignedMessage(
            { ...VECTOR_REQUEST, pathAndQuery: "/write" },
            VECTOR_PUBLIC,
            VECTOR_FINGERPRINT,
          ),
          bytes.subarray(64),
        ),
        name,
      );
    }
    assert.ok(ours.signature.startsWith(HYBRID_VECTORS.go.slice(0, 85)));
    // Randomized: a second signature of the same request differs, and
    // verifies all the same.
    const again = await signRequestHybrid(keys, VECTOR_REQUEST);
    assert.notEqual(again.signature, ours.signature);
    assert.ok(
      verifies(
        ours.postQuantumPublicKey,
        VECTOR_HYBRID_MESSAGE,
        Buffer.from(again.signature, "base64").subarray(64),
      ),
    );
    // What no server could accept is not signed.
    await assert.rejects(
      signRequestHybrid(keys, { ...VECTOR_REQUEST, host: "Example.com" }),
      /Invalid host/,
    );
  });

  it("generates a pair with the form to register it enrolled", async () => {
    const generated = await generateSigningKey();
    const keys = await signingKeys(generated.privateKey);
    assert.equal(generated.publicKey, keys.publicKey);
    assert.equal(
      generated.postQuantumFingerprint,
      keys.postQuantum.fingerprint,
    );
    assert.equal(
      generated.hybridPublicKey,
      `${generated.publicKey}.${generated.postQuantumFingerprint}`,
    );
    assert.equal(generated.hybridPublicKey.length, 105);
    assert.match(generated.postQuantumFingerprint, /^[A-Za-z0-9+/]{43}=$/);
  });
});

describe("private key forms", () => {
  const der = Buffer.from(VECTOR_PRIVATE, "base64");
  const seed = der.subarray(16);
  const rawPublic = Buffer.from(VECTOR_PUBLIC, "base64").subarray(12);

  it("takes pkcs8 as pem, base64 der v1 and v2, deriving the public key", async () => {
    // v2 (RFC 5958): version 1, the public key as attribute [1].
    const v2 = Buffer.concat([
      Buffer.from("3053020101300506032b657004220420", "hex"),
      seed,
      Buffer.from("a12303210000", "hex").subarray(0, 5),
      rawPublic,
    ]);
    for (const form of [
      VECTOR_PRIVATE,
      `  ${VECTOR_PRIVATE}\n`,
      pem("PRIVATE KEY", der),
      v2.toString("base64"),
      pem("PRIVATE KEY", v2),
    ]) {
      const keys = await signingKeys(form);
      assert.equal(keys.publicKey, VECTOR_PUBLIC, form);
      assert.equal(keys.privateKey.extractable, false);
      assert.deepEqual(keys.privateKey.usages, ["sign"]);
      // Inline (a key a person writes down) takes pkcs8 alike.
      assert.equal(
        (await signingKeys(form, { inline: true })).publicKey,
        VECTOR_PUBLIC,
      );
    }
  });

  it("takes a raw value of 32 characters or fewer as the seed, as given", async () => {
    // A random key a server hands out: its 32 characters are the seed.
    const raw = "O_wrf7UfNcg7F7pdF5nWxwBQ2M-g2D_O";
    assert.equal(raw.length, 32);
    const asPkcs8 = Buffer.concat([
      Buffer.from("302e020100300506032b657004220420", "hex"),
      Buffer.from(raw),
    ]).toString("base64");
    const expected = (await signingKeys(asPkcs8)).publicKey;
    assert.equal((await signingKeys(raw)).publicKey, expected);
    assert.equal(
      (await signingKeys(raw, { inline: true })).publicKey,
      expected,
    );
    // Shorter: zero padded, exactly as given (not trimmed).
    const short = " seed ";
    const padded = Buffer.alloc(32);
    padded.set(Buffer.from(short));
    const shortPkcs8 = Buffer.concat([
      Buffer.from("302e020100300506032b657004220420", "hex"),
      padded,
    ]).toString("base64");
    assert.equal(
      (await signingKeys(short)).publicKey,
      (await signingKeys(shortPkcs8)).publicKey,
    );
    // A key a person writes down may not be that short.
    await assert.rejects(
      signingKeys(short, { inline: true }),
      /shorter than 32 bytes/,
    );
  });

  it("refuses what is no key, never repeating the value", async () => {
    const secret =
      "MC4CAQAwBQYDK2VwBCIEIHAVKMcPlmL8PMCXghyZNgXtVWeFvyaQ3DpN4wRN3Wcp";
    const x25519 = Buffer.concat([
      Buffer.from("302e020100300506032b656e04220420", "hex"),
      seed,
    ]).toString("base64");
    for (const [value, reason, options] of [
      ["", /Private key is empty/],
      ["   \n", /Private key is empty/],
      ["file:/etc/cicada/keys/device.key", /looks like a file path/],
      ["./device.key", /looks like a file path/],
      ["~/keys/device", /looks like a file path/],
      ["C:\\keys\\device", /looks like a file path/],
      ["/etc/cicada/keys/device.pem", /looks like a file path/],
      ["/etc/cicada/keys/device", /looks like a file path/],
      ["\0".repeat(32), /all zero/],
      [x25519, /X25519/],
      [pem("PRIVATE KEY", Buffer.from(x25519, "base64")), /X25519/],
      [pem("PUBLIC KEY", der), /PRIVATE KEY/],
      [
        "-----BEGIN PRIVATE KEY-----\nnot base64!\n-----END PRIVATE KEY-----",
        /pem/,
      ],
      [
        "not a key, and longer than thirty-two bytes",
        /32 characters or less, or pkcs8/,
      ],
      [`${secret}x`, /32 characters or less, or pkcs8/],
      [VECTOR_PUBLIC, /pkcs8/],
      [
        "not a key, and longer than thirty-two bytes",
        /pkcs8 encoded/,
        { inline: true },
      ],
    ]) {
      const e = await rejection(signingKeys(value, options));
      assert.match(e.message, reason, JSON.stringify(value));
      if (value.length > 8) {
        assert.ok(!e.message.includes(value.trim()), e.message);
      }
    }
    // Not there at all, which the types can't keep out of plain
    // javascript: an environment variable which isn't set.
    for (const missing of [undefined, null]) {
      const e = await rejection(signingKeys(missing));
      assert.match(e.message, /Private key is empty/, String(missing));
    }
  });

  it("refuses a key which is no string, saying to pass its text", async () => {
    // A key file read without an encoding, in plain javascript: the
    // Buffer `readFileSync(path)` gives.
    const file = pem("PRIVATE KEY", der);
    for (const bytes of [
      Buffer.from(file),
      new TextEncoder().encode(file),
      new TextEncoder().encode(file).buffer,
      new DataView(new TextEncoder().encode(VECTOR_PRIVATE).buffer),
    ]) {
      const e = await rejection(signingKeys(bytes));
      assert.ok(e instanceof TypeError, String(e));
      assert.equal(
        e.message,
        'The private key must be a string (pkcs8 pem, base64 der, or a raw key), not bytes: read the key file as text, eg. readFileSync(path, "utf8")',
      );
    }
    for (const [value, given] of [
      [42, "a number"],
      [true, "a boolean"],
      [{ privateKey: VECTOR_PRIVATE }, "an object"],
      [[VECTOR_PRIVATE], "an object"],
    ]) {
      const e = await rejection(signingKeys(value));
      assert.ok(e instanceof TypeError, String(e));
      assert.match(e.message, new RegExp(`, not ${given}$`));
      assert.ok(!e.message.includes(VECTOR_PRIVATE), e.message);
    }
    // The same file read as text is taken.
    assert.equal(
      (await signingKeys(Buffer.from(file).toString("utf8"))).publicKey,
      VECTOR_PUBLIC,
    );
    // A signer of such a key rejects each request with the reason.
    await assert.rejects(
      requestSigner(signingKeys(Buffer.from(file)))({
        method: "POST",
        url: "https://example.com/read",
        body: "{}",
      }),
      { name: "TypeError", message: /readFileSync\(path, "utf8"\)/ },
    );
  });

  it("tells a path from a raw key", () => {
    for (const path of [
      "file:/etc/key",
      "FILE:/etc/key",
      "./key",
      "../key",
      "~/key",
      ".\\key",
      "C:/keys/k",
      "keys/device.KEY",
      "/etc/cicada/keys/device",
    ]) {
      assert.ok(looksLikeAPath(path), path);
    }
    for (const key of [
      VECTOR_PRIVATE,
      "O_wrf7UfNcg7F7pdF5nWxwBQ2M-g2D_O",
      "keys/device",
      "$HOME/key",
      // An absolute path which reads as random base64 of a raw key's length.
      "/Ab3/Ab3/Ab3/Ab3/Ab3/Ab3/Ab3/Ab3",
    ]) {
      assert.ok(!looksLikeAPath(key), key);
    }
  });

  it("refuses to tell a path of a value which is no string, as signingKeys does", () => {
    // In plain javascript: the Buffer of a file read without an
    // encoding. Thrown at once, with the reason signingKeys gives.
    const path = "file:/etc/keys/device.key";
    for (const bytes of [
      Buffer.from(path),
      new TextEncoder().encode(path),
      new TextEncoder().encode(path).buffer,
      new DataView(new TextEncoder().encode(path).buffer),
    ]) {
      assert.throws(() => looksLikeAPath(bytes), {
        name: "TypeError",
        message:
          'The private key must be a string (pkcs8 pem, base64 der, or a raw key), not bytes: read the key file as text, eg. readFileSync(path, "utf8")',
      });
    }
    for (const [value, given] of [
      [42, "a number"],
      [true, "a boolean"],
      [{ toString: () => path }, "an object"],
      [[path], "an object"],
    ]) {
      assert.throws(
        () => looksLikeAPath(value),
        (e) => {
          assert.ok(e instanceof TypeError, String(e));
          assert.match(e.message, new RegExp(`, not ${given}$`));
          assert.ok(!e.message.includes(path), e.message);
          return true;
        },
      );
    }
    // None at all is an empty key, as signingKeys takes it: no path.
    assert.equal(looksLikeAPath(undefined), false);
    assert.equal(looksLikeAPath(null), false);
    assert.equal(looksLikeAPath(""), false);
    // The same path as text is told.
    assert.equal(looksLikeAPath(Buffer.from(path).toString("utf8")), true);
  });

  it("generates a pair the signer takes", async () => {
    const { privateKey, publicKey } = await generateSigningKey();
    const der = Buffer.from(privateKey, "base64");
    assert.equal(der.length, 48);
    assert.equal(
      der.subarray(0, 16).toString("hex"),
      "302e020100300506032b657004220420",
    );
    assert.equal(Buffer.from(publicKey, "base64").length, 44);
    const keys = await signingKeys(privateKey, { inline: true });
    assert.equal(keys.publicKey, publicKey);
    const other = await generateSigningKey();
    assert.notEqual(other.privateKey, privateKey);
  });
});

describe("hosts and nonces", () => {
  it("derives the host a request is signed for from its url", () => {
    for (const [url, host] of [
      ["https://Example.com/auth", "example.com"],
      ["https://example.com:443", "example.com"],
      ["http://example.com:80/", "example.com"],
      ["http://example.com:8080", "example.com:8080"],
      ["http://10.0.0.5:9120", "10.0.0.5:9120"],
      ["http://[::1]:80", "[::1]"],
      ["http://[::1]:9120", "[::1]:9120"],
      ["wss://c.example.com/ws", "c.example.com"],
      [" https://example.com ", "example.com"],
      [new URL("https://example.com/x?y=1"), "example.com"],
    ]) {
      assert.equal(urlHost(url), host, String(url));
    }
    assert.throws(() => urlHost("ftp://example.com"), /not an http\(s\) url/);
    assert.throws(() => urlHost("example.com"), /Invalid url/);
    assert.throws(() => urlHost("https://"), /Invalid url|no host/);
    // Credentials are refused, and never repeated.
    let e;
    try {
      urlHost("https://user:hunter2@example.com");
    } catch (error) {
      e = error;
    }
    assert.match(e.message, /carries credentials/);
    assert.ok(!e.message.includes("hunter2"));
  });

  it("takes the path and query as sent, without the fragment", () => {
    assert.equal(urlPathAndQuery("https://example.com"), "/");
    assert.equal(
      urlPathAndQuery("https://example.com/read?x=1#frag"),
      "/read?x=1",
    );
    assert.equal(urlPathAndQuery("https://example.com/a b"), "/a%20b");
    // An empty query is one: `fetch` sends `/read?`, which the server
    // and the Rust client sign, though `URL.search` is "" for it.
    for (const [url, pathAndQuery] of [
      ["https://example.com/read?", "/read?"],
      [new URL("https://example.com/read?"), "/read?"],
      ["https://example.com?", "/?"],
      ["https://example.com/read?#frag", "/read?"],
      // A `?` in the fragment is no query.
      ["https://example.com/read#a?b", "/read"],
      ["https://example.com/read#?", "/read"],
      ["https://example.com/read?x=1#a?b", "/read?x=1"],
    ]) {
      assert.equal(urlPathAndQuery(url), pathAndQuery, String(url));
    }
  });

  it("validates hosts and nonces as the server does", () => {
    assert.ok(validHost("example.com"));
    assert.ok(validHost("[::1]:9120"));
    assert.ok(!validHost("Example.com"));
    assert.ok(!validHost(""));
    assert.ok(!validHost("a".repeat(261)));
    assert.ok(validNonce(NONCE));
    assert.ok(validNonce("a-b_c-d_e-f_g-h_"));
    assert.ok(!validNonce("tooshort"));
    assert.ok(!validNonce("a".repeat(65)));
    assert.ok(!validNonce(`${NONCE}!`));
    const nonce = randomNonce();
    assert.match(nonce, /^[0-9a-f]{32}$/);
    assert.notEqual(nonce, randomNonce());
  });
});

describe("signed request headers", () => {
  it("makes the six headers of a request made now, signed with both keys", async () => {
    const keys = await signingKeys(VECTOR_PRIVATE);
    const before = Date.now();
    const headers = await signedRequestHeaders(
      keys,
      "example.com",
      "POST",
      "/read?x=1",
      VECTOR_BODY,
    );
    // In the Rust client's order, each once.
    assert.deepEqual(Object.keys(headers), [
      "x-api-public-key",
      "x-api-pq-public-key",
      "x-api-host",
      "x-api-timestamp",
      "x-api-nonce",
      "x-api-signature",
    ]);
    assert.deepEqual(Object.keys(headers), SIGNED_REQUEST_HEADERS);
    assert.equal(headers[API_PUBLIC_KEY_HEADER], VECTOR_PUBLIC);
    assert.equal(headers[API_PQ_PUBLIC_KEY_HEADER], keys.postQuantum.publicKey);
    assert.equal(headers[API_HOST_HEADER], "example.com");
    const timestamp = Number(headers[API_TIMESTAMP_HEADER]);
    assert.ok(timestamp >= before && timestamp <= Date.now());
    assert.match(headers[API_TIMESTAMP_HEADER], /^\d+$/);
    assert.ok(validNonce(headers[API_NONCE_HEADER]));
    // What a proxy in front of the server has to let through: the two
    // long headers come to about 7.2 KB.
    assert.equal(headers[API_PQ_PUBLIC_KEY_HEADER].length, 2632);
    assert.equal(headers[API_SIGNATURE_HEADER].length, 4500);
    assert.equal(
      Buffer.from(headers[API_SIGNATURE_HEADER], "base64").length,
      3373,
    );
    const size = Object.entries(headers).reduce(
      (n, [name, value]) => n + name.length + value.length,
      0,
    );
    assert.ok(size > 7_100 && size < 7_400, String(size));
    assert.ok(await verifiesHeaders(headers, "POST", "/read?x=1", VECTOR_BODY));
    // Over nothing else.
    for (const [method, path, body] of [
      ["GET", "/read?x=1", VECTOR_BODY],
      ["POST", "/read", VECTOR_BODY],
      ["POST", "/read?x=1", "{}"],
    ]) {
      assert.ok(!(await verifiesHeaders(headers, method, path, body)));
    }
    // A new nonce every call; the keys are the same.
    const again = await signedRequestHeaders(
      keys,
      "example.com",
      "POST",
      "/read?x=1",
      VECTOR_BODY,
    );
    assert.notEqual(again[API_NONCE_HEADER], headers[API_NONCE_HEADER]);
    assert.notEqual(again[API_SIGNATURE_HEADER], headers[API_SIGNATURE_HEADER]);
    assert.equal(
      again[API_PQ_PUBLIC_KEY_HEADER],
      headers[API_PQ_PUBLIC_KEY_HEADER],
    );
  });

  it("makes the five headers of the Ed25519 signature alone, when told to", async () => {
    const keys = await signingKeys(VECTOR_PRIVATE);
    const headers = await signedRequestHeaders(
      keys,
      "example.com",
      "POST",
      "/read?x=1",
      VECTOR_BODY,
      { scheme: "ed25519" },
    );
    assert.deepEqual(Object.keys(headers), [
      "x-api-public-key",
      "x-api-host",
      "x-api-timestamp",
      "x-api-nonce",
      "x-api-signature",
    ]);
    assert.equal(
      Buffer.from(headers[API_SIGNATURE_HEADER], "base64").length,
      64,
    );
    assert.equal(headers[API_SIGNATURE_HEADER].length, 88);
    // The signature of the message as it was before 12, which an 11
    // server verifies.
    const message = await messageOf(headers, "POST", "/read?x=1", VECTOR_BODY);
    assert.ok(message.startsWith(`${SIGNED_REQUEST_VERSION}\n`));
    assert.ok(verifies(VECTOR_PUBLIC, message, headers[API_SIGNATURE_HEADER]));
    assert.ok(await verifiesHeaders(headers, "POST", "/read?x=1", VECTOR_BODY));
    // The url signer and the request signer take the scheme too.
    for (const signed of [
      await signedRequestHeadersForUrl(
        keys,
        "POST",
        "https://example.com/read?x=1",
        VECTOR_BODY,
        { scheme: "ed25519" },
      ),
      await requestSigner(keys, { scheme: "ed25519" })({
        method: "POST",
        url: "https://example.com/read?x=1",
        body: VECTOR_BODY,
      }),
    ]) {
      assert.equal(signed[API_PQ_PUBLIC_KEY_HEADER], undefined);
      assert.ok(
        verifies(
          VECTOR_PUBLIC,
          await messageOf(signed, "POST", "/read?x=1", VECTOR_BODY),
          signed[API_SIGNATURE_HEADER],
        ),
      );
    }
    // Forced "hybrid" is the default here, the runtime has ML-DSA-65.
    for (const signed of [
      await signedRequestHeaders(keys, "example.com", "POST", "/read", "", {
        scheme: "hybrid",
      }),
      await requestSigner(keys, { scheme: "hybrid" })({
        method: "POST",
        url: "https://example.com/read",
      }),
    ]) {
      assert.ok(await verifiesHeaders(signed, "POST", "/read", ""));
      assert.ok(signed[API_PQ_PUBLIC_KEY_HEADER]);
    }
    assert.equal(signatureScheme(keys), "hybrid");
    assert.equal(signatureScheme(keys, { scheme: "ed25519" }), "ed25519");
    assert.equal(
      signatureScheme({
        privateKey: keys.privateKey,
        publicKey: VECTOR_PUBLIC,
      }),
      "ed25519",
    );
  });

  it("signs keys without their ML-DSA-65 key with the Ed25519 key alone, and refuses to force both", async () => {
    // Keys put together by hand, as before 12.
    const { privateKey, publicKey } = await signingKeys(VECTOR_PRIVATE);
    const keys = { privateKey, publicKey };
    const headers = await signedRequestHeaders(
      keys,
      "example.com",
      "POST",
      "/read",
      "{}",
    );
    assert.equal(headers[API_PQ_PUBLIC_KEY_HEADER], undefined);
    assert.ok(await verifiesHeaders(headers, "POST", "/read", "{}"));
    await assert.rejects(
      signedRequestHeaders(keys, "example.com", "POST", "/read", "{}", {
        scheme: "hybrid",
      }),
      /has no ML-DSA-65.*scheme "ed25519"/,
    );
    await assert.rejects(signRequestHybrid(keys, VECTOR_REQUEST), /ML-DSA-65/);
    assert.throws(() => hybridPublicKey(keys), /Register the public key alone/);
  });

  it("drops the signature headers among a signer's own, the signature's replace them", async () => {
    const keys = signingKeys(VECTOR_PRIVATE);
    const signed = await requestSigner(keys, {
      scheme: "ed25519",
      headers: {
        "X-API-PQ-PUBLIC-KEY": "stray",
        "X-Api-Signature": "stray",
        "x-api-type": "Device",
      },
    })({ method: "POST", url: "https://example.com/read", body: "{}" });
    assert.deepEqual(Object.keys(signed), [
      "x-api-type",
      "x-api-public-key",
      "x-api-host",
      "x-api-timestamp",
      "x-api-nonce",
      "x-api-signature",
    ]);
    assert.ok(await verifiesHeaders(signed, "POST", "/read", "{}"));
  });

  it("signs for the host and path of a url", async () => {
    const keys = await signingKeys(VECTOR_PRIVATE);
    const headers = await signedRequestHeadersForUrl(
      keys,
      "POST",
      "https://Example.com:443/read?x=1#frag",
      "",
    );
    assert.equal(headers[API_HOST_HEADER], "example.com");
    assert.ok(await verifiesHeaders(headers, "POST", "/read?x=1", ""));
    // An empty query is signed as sent, by the url signer and the
    // request signer alike.
    for (const emptyQuery of [
      await signedRequestHeadersForUrl(
        keys,
        "POST",
        "https://example.com/read?",
        "",
      ),
      await requestSigner(keys)({
        method: "POST",
        url: "https://example.com/read?",
      }),
    ]) {
      assert.ok(await verifiesHeaders(emptyQuery, "POST", "/read?", ""));
    }
    await assert.rejects(
      signedRequestHeadersForUrl(
        keys,
        "POST",
        "https://u:p@example.com/read",
        "",
      ),
      /carries credentials/,
    );
  });

  it("signs the path after an address, the one the server receives", async () => {
    const sign = requestSigner(signingKeys(VECTOR_PRIVATE), {
      address: "https://example.com/app/",
      headers: { "x-api-type": "Device", [API_HOST_HEADER]: "ignored" },
    });
    const headers = await sign({
      method: "POST",
      url: "https://example.com/app/read?x=1",
      body: VECTOR_BODY,
    });
    assert.equal(headers["x-api-type"], "Device");
    // The signed headers win over the extra ones.
    assert.equal(headers[API_HOST_HEADER], "example.com");
    assert.ok(await verifiesHeaders(headers, "POST", "/read?x=1", VECTOR_BODY));
    // The address itself is `/`; a request without a body signs the
    // empty one.
    const root = await sign({ method: "GET", url: "https://example.com/app" });
    assert.ok(await verifiesHeaders(root, "GET", "/", ""));
    for (const url of [
      "https://example.com/other/read",
      "https://example.com/approved",
      // Sent as `/read`, which isn't under the address.
      "https://example.com/app/../read",
      "https://example.com/app/%2e%2e/read",
      // Another origin.
      "http://example.com/app/read",
      "https://example.com:8443/app/read",
      "https://other.example.com/app/read",
    ]) {
      await assert.rejects(
        sign({ method: "POST", url }),
        /not under the address/,
        url,
      );
    }
  });

  it("signs the path after an address as fetch sends it, not the url's text", async () => {
    const keys = signingKeys(VECTOR_PRIVATE);
    /** Whether `url` under `address` is signed over `pathAndQuery`. */
    const signsOver = async (address, url, pathAndQuery) => {
      const headers = await requestSigner(keys, { address })({
        method: "POST",
        url,
      });
      return await verifiesHeaders(headers, "POST", pathAndQuery, "");
    };
    for (const [address, url, pathAndQuery] of [
      // fetch removes dot segments, turns `\` into `/` and percent
      // encodes what the path and query don't take as is.
      ["https://example.com/app", "https://example.com/app/x/../read", "/read"],
      [
        "https://example.com/app",
        "https://example.com/app/read^1",
        "/read%5E1",
      ],
      [
        "https://example.com/app",
        "https://example.com/app/read/{id}",
        "/read/%7Bid%7D",
      ],
      [
        "https://example.com/app",
        "https://example.com/app/read?q=a'b",
        "/read?q=a%27b",
      ],
      ["https://example.com/app", "https://example.com/app\\read", "/read"],
      ["https://example.com/app", "https://example.com/app/read?", "/read?"],
      ["https://example.com/app", "https://example.com/app?x=1", "/?x=1"],
      ["https://example.com/app", "https://example.com/app/read#f", "/read"],
      // The address with a trailing slash, as the host, or as the
      // origin with another spelling.
      ["https://example.com/app/", "https://example.com/app/read", "/read"],
      ["https://example.com", "https://example.com/read?x=1", "/read?x=1"],
      ["https://example.com/", "https://example.com/read", "/read"],
      ["https://Example.com:443/app", "https://example.com/app/read", "/read"],
      ["https://example.com/a b", "https://example.com/a%20b/read", "/read"],
    ]) {
      assert.ok(await signsOver(address, url, pathAndQuery), url);
    }
    // An address which is no prefix of a path.
    for (const [address, reason] of [
      ["https://example.com/app?x=1", /query or a fragment/],
      ["https://example.com/app?", /query or a fragment/],
      ["https://example.com/app#f", /query or a fragment/],
      ["https://u:p@example.com/app", /carries credentials/],
      ["example.com/app", /Invalid url/],
    ]) {
      assert.throws(() => requestSigner(keys, { address }), reason, address);
    }
  });

  it("signs what a server receives, with an address and without", async (t) => {
    // A proxy in front of the server strips `/app`: the server sees the
    // path after it.
    const { url: origin, received } = await serve(t, (_req, res) => {
      res.writeHead(200, { "content-type": "application/json" });
      res.end("{}");
    });
    const keys = signingKeys(VECTOR_PRIVATE);
    for (const [address, prefix] of [
      [`${origin}/app`, "/app"],
      [undefined, ""],
    ]) {
      const sign = requestSigner(keys, { address });
      for (const path of [
        "/x/../read",
        "/read^1",
        "/read/{id}",
        "/read?q=a'b",
        "/read?",
        "/read?x=1#frag",
      ]) {
        await fetchSignedJson(
          `${origin}${prefix}${path}`,
          { method: "POST", body: VECTOR_BODY },
          sign,
        );
        const { url, headers, body } = received.at(-1);
        assert.ok(url.startsWith(prefix), url);
        assert.ok(
          await verifiesHeaders(
            headers,
            "POST",
            url.slice(prefix.length),
            body,
          ),
          `${address}: ${path} sent as ${url}`,
        );
      }
    }
  });

  it("signs for a configured host, and for the url's by default", async () => {
    const keys = await signingKeys(VECTOR_PRIVATE);
    const byUrl = await requestSigner(keys)({
      method: "POST",
      url: "https://Example.com/read",
      body: "{}",
    });
    assert.equal(byUrl[API_HOST_HEADER], "example.com");
    const tunneled = await requestSigner(keys, { host: "core.internal:9120" })({
      method: "POST",
      url: "http://127.0.0.1:9120/read",
      body: "{}",
    });
    assert.equal(tunneled[API_HOST_HEADER], "core.internal:9120");
    assert.ok(await verifiesHeaders(tunneled, "POST", "/read", "{}"));
  });

  it("rejects every request with the reason a key doesn't parse", async () => {
    const sign = requestSigner(
      signingKeys("not a key, and longer than thirty-two bytes"),
    );
    for (let i = 0; i < 2; i++) {
      await assert.rejects(
        sign({ method: "POST", url: "https://example.com/read", body: "{}" }),
        /32 characters or less, or pkcs8/,
      );
    }
  });

  it("leaves a key which doesn't parse to the requests it signs", async () => {
    // Nobody awaits the key before the first request: until then its
    // rejection would be an unhandled one, which ends a process.
    const unhandled = [];
    const record = (reason) => unhandled.push(reason);
    process.on("unhandledRejection", record);
    try {
      const keys = signingKeys("file:/etc/key");
      const sign = requestSigner(keys);
      // Also where there will be no request: an address it refuses.
      assert.throws(
        () =>
          requestSigner(signingKeys("file:/etc/key"), {
            address: "https://user:password@example.com",
          }),
        /credentials/,
      );
      // Node tells of unhandled rejections before the next immediate.
      await new Promise((resolve) => setImmediate(resolve));
      assert.deepEqual(unhandled, []);
      // The request still rejects, and so does the caller's own promise.
      await assert.rejects(
        sign({ method: "POST", url: "https://example.com/read" }),
        /looks like a file path/,
      );
      await assert.rejects(keys, /looks like a file path/);
    } finally {
      process.off("unhandledRejection", record);
    }
  });
});

describe("fetchSignedJson", () => {
  const sign = requestSigner(signingKeys(VECTOR_PRIVATE), {
    headers: { "x-api-type": "User" },
  });
  const init = {
    method: "post",
    body: VECTOR_BODY,
    headers: { "content-type": "application/json", "X-Trace": "t" },
  };

  it("sends the request signed, without redirects or cookies", async () => {
    mockFetch(Response.json({ ok: true }));
    assert.deepEqual(
      await fetchSignedJson("https://example.com/read?x=1", init, sign),
      { ok: true },
    );
    assert.equal(sent.length, 1);
    const [{ input, init: sentInit }] = sent;
    assert.equal(input, "https://example.com/read?x=1");
    // `fetch` sends `post` as `POST`: signed as sent.
    assert.equal(sentInit.method, "POST");
    assert.equal(sentInit.body, VECTOR_BODY);
    assert.equal(sentInit.redirect, "error");
    assert.equal(sentInit.credentials, "omit");
    const { headers } = sentInit;
    assert.equal(headers["content-type"], "application/json");
    assert.equal(headers["x-trace"], "t");
    assert.equal(headers["x-api-type"], "User");
    assert.equal(headers[API_PUBLIC_KEY_HEADER], VECTOR_PUBLIC);
    assert.ok(await verifiesHeaders(headers, "POST", "/read?x=1", VECTOR_BODY));
  });

  it("keeps a redirect or cookie policy of its own", async () => {
    mockFetch(Response.json({}));
    await fetchSignedJson(
      "https://example.com/read",
      { ...init, redirect: "follow", credentials: "include" },
      sign,
    );
    assert.equal(sent[0].init.redirect, "follow");
    assert.equal(sent[0].init.credentials, "include");
  });

  it("sends a request without a body signed over the empty one", async () => {
    mockFetch(Response.json({}));
    await fetchSignedJson("https://example.com/user", { method: "GET" }, sign);
    const { headers } = sent[0].init;
    assert.equal(sent[0].init.body, undefined);
    assert.ok(await verifiesHeaders(headers, "GET", "/user", ""));
  });

  it("sends the request once more, signed anew, when its timestamp was refused", async () => {
    const refusal = Response.json(
      { error: `${SIGNED_AT_ANOTHER_TIME}: 1718000000000`, trace: [] },
      { status: 401 },
    );
    mockFetch(
      refusal,
      new Response(null, { status: 200 }),
      Response.json({ ok: true }),
    );
    const signal = new AbortController().signal;
    assert.deepEqual(
      await fetchSignedJson(
        "https://example.com/read",
        { ...init, signal },
        sign,
      ),
      { ok: true },
    );
    assert.equal(sent.length, 3);
    const [first, head, second] = sent;
    assert.equal(head.init.method, "HEAD");
    assert.equal(head.init.redirect, "error");
    assert.equal(head.init.credentials, "omit");
    // The caller's signal stops the warm-up too.
    assert.equal(head.init.signal, signal);
    assert.equal(second.init.signal, signal);
    assert.equal(second.init.method, "POST");
    assert.equal(second.init.body, VECTOR_BODY);
    assert.notEqual(
      second.init.headers[API_NONCE_HEADER],
      first.init.headers[API_NONCE_HEADER],
    );
    assert.ok(
      await verifiesHeaders(second.init.headers, "POST", "/read", VECTOR_BODY),
    );
  });

  it(
    "gives up when the caller aborts during the warm-up",
    { timeout: 10000 },
    async (t) => {
      // Eg. a proxy holding the `HEAD` open past the caller's timeout.
      const controller = new AbortController();
      const server = await serve(t, (req, res) => {
        if (req.method === "HEAD") {
          // Held open: only the signal ends it.
          controller.abort(new Error("timed out"));
          return;
        }
        res.writeHead(401, { "content-type": "application/json" });
        res.end(
          JSON.stringify({ error: `${SIGNED_AT_ANOTHER_TIME}: 1`, trace: [] }),
        );
      });
      const e = await rejection(
        fetchSignedJson(
          `${server.url}/read`,
          { ...init, signal: controller.signal },
          sign,
        ),
      );
      assert.equal(e.status, 1);
      assert.deepEqual(e.result.trace, ["Error: timed out"]);
      // The request isn't sent again once aborted.
      assert.deepEqual(
        server.received.map(({ method }) => method),
        ["POST", "HEAD"],
      );
    },
  );

  it("takes a second refusal, and any other 401, as the answer", async () => {
    const refused = { error: `${SIGNED_AT_ANOTHER_TIME}: 1`, trace: [] };
    mockFetch(
      Response.json(refused, { status: 401 }),
      () => {
        throw new TypeError("fetch failed");
      },
      Response.json(refused, { status: 401 }),
    );
    let e = await rejection(
      fetchSignedJson("https://example.com/read", init, sign),
    );
    assert.deepEqual(e, { status: 401, result: refused, server: true });
    assert.equal(sent.length, 3);

    const other = { error: "Invalid client credentials", trace: [] };
    mockFetch(Response.json(other, { status: 401 }));
    e = await rejection(
      fetchSignedJson("https://example.com/read", init, sign),
    );
    assert.deepEqual(e, { status: 401, result: other, server: true });
    assert.equal(sent.length, 1);
  });

  it("sends the Basic credentials of a proxy along, unsigned", async () => {
    // Behind a proxy doing basic auth which passes its Authorization on:
    // the server passes another scheme than Bearer over next to the
    // signature, which covers neither.
    const refusal = Response.json(
      { error: `${SIGNED_AT_ANOTHER_TIME}: 1718000000000`, trace: [] },
      { status: 401 },
    );
    for (const basic of [
      "Basic dXNlcjpodW50ZXIy",
      "basic dXNlcjpodW50ZXIy",
      'Digest username="u"',
    ]) {
      mockFetch(
        refusal.clone(),
        new Response(null, { status: 200 }),
        Response.json({ ok: true }),
      );
      assert.deepEqual(
        await fetchSignedJson(
          "https://example.com/read",
          { ...init, headers: { ...init.headers, Authorization: basic } },
          sign,
        ),
        { ok: true },
        basic,
      );
      const [first, head, second] = sent;
      // The warm-up too, so the proxy lets it through to open the
      // connection.
      assert.deepEqual(head.init.headers, { authorization: basic });
      for (const { init: sentInit } of [first, second]) {
        const { headers } = sentInit;
        assert.equal(headers.authorization, basic);
        assert.ok(
          await verifiesHeaders(headers, "POST", "/read", VECTOR_BODY),
          basic,
        );
      }
    }
  });

  it("refuses other credentials, a body which isn't bytes, and a key which isn't one, sending nothing", async () => {
    mockFetch();
    // What the server takes over the signature: an api key, and an
    // Authorization holding a jwt as it reads it (the Bearer scheme in
    // any case, or no scheme at all; one which isn't visible ASCII it
    // refuses first).
    for (const extra of [
      { authorization: "jwt" },
      { Authorization: "Bearer jwt" },
      { authorization: "bEaReR \t jwt" },
      { authorization: "" },
      { authorization: "Basic" },
      { authorization: "Basic dXNlcjpwä" },
      { "X-API-KEY": "k" },
      { "x-api-secret": "s" },
    ]) {
      const e = await rejection(
        fetchSignedJson(
          "https://example.com/read",
          { ...init, headers: { ...init.headers, ...extra } },
          sign,
        ),
      );
      assert.equal(e.status, 1, JSON.stringify(extra));
      assert.equal(e.result.trace[0], `Error: ${OTHER_CREDENTIALS}`);
    }
    // Among the signer's own headers too.
    for (const headers of [
      { Authorization: "Bearer jwt" },
      { "x-api-key": "k" },
    ]) {
      const e = await rejection(
        fetchSignedJson(
          "https://example.com/read",
          init,
          requestSigner(signingKeys(VECTOR_PRIVATE), { headers }),
        ),
      );
      assert.equal(e.status, 1);
      assert.equal(e.result.trace[0], `Error: ${OTHER_CREDENTIALS}`);
    }
    // `fetch` does not send a url with credentials (its error would
    // repeat them): the refusal names the header to pass them in.
    let e = await rejection(
      fetchSignedJson("https://u:hunter2@example.com/read", init, sign),
    );
    assert.equal(e.status, 1);
    assert.match(e.result.trace[0], /carries credentials/);
    assert.match(e.result.trace[0], /Authorization: Basic/);
    assert.ok(!e.result.trace[0].includes("hunter2"));
    e = await rejection(
      fetchSignedJson(
        "https://example.com/read",
        { ...init, body: new FormData() },
        sign,
      ),
    );
    assert.equal(e.status, 1);
    assert.match(e.result.trace[0], /string or bytes/);
    e = await rejection(
      fetchSignedJson(
        "https://example.com/read",
        init,
        requestSigner(signingKeys("file:/etc/key")),
      ),
    );
    assert.equal(e.status, 1);
    assert.match(e.result.trace[0], /looks like a file path/);
    // A header `fetch` wouldn't send rejects like the rest, never with
    // the bare TypeError.
    e = await rejection(
      fetchSignedJson(
        "https://example.com/read",
        { ...init, headers: { "x-a": "a\nb" } },
        sign,
      ),
    );
    assert.equal(e.status, 1);
    assert.equal(e.result.error, "Request failed with error");
    assert.ok(e.error instanceof TypeError);
    assert.equal(sent.length, 0);
  });

  it("reports a network failure like fetchJson", async () => {
    mockFetch(() => {
      throw new TypeError("fetch failed", { cause: new Error("ECONNREFUSED") });
    });
    const e = await rejection(
      fetchSignedJson("https://example.com/read", init, sign),
    );
    assert.equal(e.status, 1);
    assert.deepEqual(e.result.trace, [
      "TypeError: fetch failed",
      "Error: ECONNREFUSED",
    ]);
  });

  it("says what to do when the server refuses how a request was signed", async () => {
    const url = "https://example.com/read";
    const ed25519 = requestSigner(signingKeys(VECTOR_PRIVATE), {
      scheme: "ed25519",
    });
    // Signed with the Ed25519 key alone, for a key which is enrolled.
    const required = {
      error: `${POST_QUANTUM_SIGNATURE_REQUIRED}: this key is registered with its post-quantum key (or signed with it before), a request signed with the Ed25519 key alone is no longer taken. Sign with a client which makes both signatures`,
      trace: ["a line of the server"],
    };
    mockFetch(Response.json(required, { status: 401 }));
    let e = await rejection(fetchSignedJson(url, init, ed25519));
    assert.equal(e.status, 401);
    assert.equal(e.server, true);
    // The server's error stays as it is, for whoever matches on it.
    assert.equal(e.result.error, required.error);
    assert.match(
      e.result.trace[0],
      /signed with the Ed25519 key alone: its signer is set to \(scheme "ed25519"\)/,
    );
    assert.deepEqual(e.result.trace.slice(1), required.trace);
    // Never sent again with the other scheme: the server comes first.
    assert.equal(sent.length, 1);

    // Signed with both keys, for a server before 12.
    const old = {
      error: "X-API-SIGNATURE is not a signature (64 bytes, base64)",
      trace: [],
    };
    mockFetch(Response.json(old, { status: 401 }));
    e = await rejection(fetchSignedJson(url, init, sign));
    assert.ok(sent[0].init.headers[API_PQ_PUBLIC_KEY_HEADER]);
    assert.equal(e.result.error, old.error);
    assert.match(e.result.trace[0], /a server before mogh_auth 12/);
    assert.match(e.result.trace[0], /scheme "ed25519"/);
    assert.equal(sent.length, 1);

    // Signed with both keys, whose ML-DSA-65 key got lost on the way.
    const dropped = {
      error: `${old.error}: it is a hybrid signature, which comes with X-API-PQ-PUBLIC-KEY`,
      trace: [],
    };
    mockFetch(Response.json(dropped, { status: 401 }));
    e = await rejection(fetchSignedJson(url, init, sign));
    assert.match(e.result.trace[0], /didn't reach the server/);
    assert.match(e.result.trace[0], /7\.2 KB/);

    // The same answers to the other scheme, another 401, and what is
    // not the server's own error are passed on as they are.
    for (const [answer, signer] of [
      [Response.json(required, { status: 401 }), sign],
      [Response.json(old, { status: 401 }), ed25519],
      [Response.json(required, { status: 403 }), ed25519],
      [
        Response.json(
          { error: "Invalid client credentials", trace: [] },
          { status: 401 },
        ),
        ed25519,
      ],
      [new Response(required.error, { status: 401 }), ed25519],
    ]) {
      const body = await answer.clone().text();
      mockFetch(answer);
      e = await rejection(fetchSignedJson(url, init, signer));
      assert.ok(
        !e.result.trace.some((line) => /This client signed/.test(line)),
        body,
      );
    }
  });

  it("rejects with a failure to derive the ML-DSA-65 key, rather than sign without it", async () => {
    // The runtime has ML-DSA-65: a failure making the key is no lack of
    // it, and isn't hidden by signing with the Ed25519 key alone.
    assert.equal(await postQuantumSignaturesSupported(), true);
    const subtle = globalThis.crypto.subtle;
    subtle.importKey = async (format, ...rest) => {
      if (format === "raw-seed")
        throw new DOMException("boom", "OperationError");
      return await SubtleCrypto.prototype.importKey.call(
        subtle,
        format,
        ...rest,
      );
    };
    try {
      await assert.rejects(signingKeys(VECTOR_PRIVATE), {
        name: "OperationError",
      });
      mockFetch();
      const e = await rejection(
        fetchSignedJson(
          "https://example.com/read",
          init,
          requestSigner(signingKeys(VECTOR_PRIVATE)),
        ),
      );
      assert.equal(e.status, 1);
      assert.deepEqual(e.result.trace, ["OperationError: boom"]);
      assert.equal(sent.length, 0);
    } finally {
      delete subtle.importKey;
    }
    assert.ok((await signingKeys(VECTOR_PRIVATE)).postQuantum);
  });
});

describe("MoghAuthClient with a signing key", () => {
  it("signs its manage requests, and has no static headers", async () => {
    const credential = { sign: requestSigner(signingKeys(VECTOR_PRIVATE)) };
    assert.deepEqual(credentialHeaders(credential), {});
    assert.equal(credentialSigner(credential), credential.sign);
    assert.equal(credentialSigner({ key: "k", secret: "s" }), undefined);
    assert.equal(credentialSigner("jwt"), undefined);
    assert.equal(credentialSigner(undefined), undefined);

    mockFetch(Response.json({ user_id: "u" }));
    const auth = MoghAuthClient("https://example.com/auth", credential);
    assert.deepEqual(await auth.manage("GetUserId", {}), { user_id: "u" });
    const [{ input, init }] = sent;
    assert.equal(input, "https://example.com/auth/manage/GetUserId");
    assert.equal(init.credentials, "omit");
    assert.equal(init.redirect, "error");
    assert.equal(init.headers["content-type"], "application/json");
    assert.equal(init.headers.authorization, undefined);
    assert.ok(
      await verifiesHeaders(
        init.headers,
        "POST",
        "/auth/manage/GetUserId",
        init.body,
      ),
    );
  });
});
