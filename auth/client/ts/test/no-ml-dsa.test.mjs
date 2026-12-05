// A runtime whose WebCrypto has no ML-DSA-65 (node before 24.7, a
// browser without it): requests are signed with the Ed25519 key alone.
// Its own file, so its own process: the client finds out once whether
// the runtime has ML-DSA-65.
import assert from "node:assert/strict";
import { createPublicKey, verify as nodeVerify } from "node:crypto";
import { afterEach, describe, it } from "node:test";
import { NOT_SUPPORTED, refuseMlDsa, setLocalStorage } from "./helpers.mjs";

setLocalStorage({ value: undefined });

const refuseWith = refuseMlDsa(
  () => new DOMException("boom", "OperationError"),
);

const {
  API_PQ_PUBLIC_KEY_HEADER,
  API_PUBLIC_KEY_HEADER,
  API_SIGNATURE_HEADER,
  POST_QUANTUM_SIGNATURE_REQUIRED,
  fetchSignedJson,
  generateSigningKey,
  hybridPublicKey,
  postQuantumSignaturesSupported,
  requestSigner,
  signedMessage,
  signedRequestHeaders,
  signingKeys,
} = await import("../dist/lib.js");

const VECTOR_PRIVATE =
  "MC4CAQAwBQYDK2VwBCIEINTuctv5E1hK1bbY8fdp+K06/nwoy/HU++CXqI9EdVhC";
const VECTOR_PUBLIC =
  "MCowBQYDK2VwAyEAGb9ECWmEzf6FQbrBZ9w7lshQhqowtrbLDFw4rXAxZuE=";

const realFetch = globalThis.fetch;
afterEach(() => {
  globalThis.fetch = realFetch;
});

describe("a runtime without ML-DSA-65", () => {
  it("takes no other failure for the lack of it", async () => {
    // An error which says nothing of what the runtime has rejects,
    // and is found out anew the next time.
    for (let i = 0; i < 2; i++) {
      await assert.rejects(postQuantumSignaturesSupported(), {
        name: "OperationError",
      });
      await assert.rejects(signingKeys(VECTOR_PRIVATE), {
        name: "OperationError",
      });
    }
    refuseWith(NOT_SUPPORTED);
    assert.equal(await postQuantumSignaturesSupported(), false);
  });

  it("parses keys without their ML-DSA-65 key", async () => {
    const keys = await signingKeys(VECTOR_PRIVATE);
    assert.equal(keys.publicKey, VECTOR_PUBLIC);
    assert.equal(keys.postQuantum, undefined);
    assert.throws(
      () => hybridPublicKey(keys),
      (e) => {
        assert.match(e.message, /has no ML-DSA-65/);
        assert.match(e.message, /Node\.js 24\.7 or later/);
        assert.match(e.message, /Register the public key alone/);
        return true;
      },
    );
    const generated = await generateSigningKey();
    assert.deepEqual(Object.keys(generated).sort(), [
      "privateKey",
      "publicKey",
    ]);
    assert.equal(
      (await signingKeys(generated.privateKey)).publicKey,
      generated.publicKey,
    );
  });

  it("signs with the Ed25519 key alone, and fails when told to sign with both", async () => {
    const keys = await signingKeys(VECTOR_PRIVATE);
    const headers = await signedRequestHeaders(
      keys,
      "example.com",
      "POST",
      "/read",
      "{}",
    );
    assert.equal(Object.keys(headers).length, 5);
    assert.equal(headers[API_PQ_PUBLIC_KEY_HEADER], undefined);
    assert.equal(headers[API_PUBLIC_KEY_HEADER], VECTOR_PUBLIC);
    const message = await signedMessage({
      host: "example.com",
      method: "POST",
      pathAndQuery: "/read",
      timestamp: Number(headers["x-api-timestamp"]),
      nonce: headers["x-api-nonce"],
      body: "{}",
    });
    assert.ok(
      nodeVerify(
        null,
        Buffer.from(message),
        createPublicKey({
          key: Buffer.from(VECTOR_PUBLIC, "base64"),
          format: "der",
          type: "spki",
        }),
        Buffer.from(headers[API_SIGNATURE_HEADER], "base64"),
      ),
    );
    for (const signing of [
      signedRequestHeaders(keys, "example.com", "POST", "/read", "{}", {
        scheme: "hybrid",
      }),
      requestSigner(keys, { scheme: "hybrid" })({
        method: "POST",
        url: "https://example.com/read",
      }),
    ]) {
      await assert.rejects(signing, /has no ML-DSA-65.*scheme "ed25519"/);
    }
  });

  it("says what to do when the server takes the key's requests signed with both keys only", async () => {
    const refused = {
      error: `${POST_QUANTUM_SIGNATURE_REQUIRED}: this key is registered with its post-quantum key (or signed with it before), a request signed with the Ed25519 key alone is no longer taken. Sign with a client which makes both signatures`,
      trace: ["a line of the server"],
    };
    const sent = [];
    globalThis.fetch = async (input, init) => {
      sent.push({ input, init });
      return Response.json(refused, { status: 401 });
    };
    let e;
    try {
      await fetchSignedJson(
        "https://example.com/read",
        { method: "POST", body: "{}" },
        requestSigner(signingKeys(VECTOR_PRIVATE)),
      );
    } catch (error) {
      e = error;
    }
    assert.equal(e.status, 401);
    assert.equal(e.server, true);
    assert.equal(e.result.error, refused.error);
    assert.match(e.result.trace[0], /has no ML-DSA-65/);
    assert.match(e.result.trace[0], /Node\.js 24\.7 or later/);
    // And what to do where the runtime stays.
    assert.match(
      e.result.trace[0],
      /a signing key of its own which is not enrolled/,
    );
    assert.deepEqual(e.result.trace.slice(1), refused.trace);
    // Sent once: nothing is sent again with another scheme.
    assert.equal(sent.length, 1);
  });
});
