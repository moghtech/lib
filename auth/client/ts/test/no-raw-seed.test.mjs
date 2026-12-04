// A runtime whose WebCrypto doesn't know the `raw-seed` key format an
// ML-DSA-65 key is made from: binding an unknown format throws a
// TypeError before the algorithm is looked at (node before 24.7, a
// browser without ML-DSA). Its own process, like no-ml-dsa.test.mjs.
import assert from "node:assert/strict";
import { it } from "node:test";
import { refuseMlDsa, setLocalStorage } from "./helpers.mjs";

setLocalStorage({ value: undefined });

refuseMlDsa(
  () =>
    new TypeError(
      "Failed to execute 'importKey' on 'SubtleCrypto': 1st argument 'raw-seed' is not a valid enum value of type KeyFormat.",
    ),
);

const {
  API_PQ_PUBLIC_KEY_HEADER,
  postQuantumSignaturesSupported,
  signedRequestHeaders,
  signingKeys,
} = await import("../dist/lib.js");

it("is a runtime without ML-DSA-65, whose requests are signed with the Ed25519 key alone", async () => {
  assert.equal(await postQuantumSignaturesSupported(), false);
  const keys = await signingKeys(
    "MC4CAQAwBQYDK2VwBCIEINTuctv5E1hK1bbY8fdp+K06/nwoy/HU++CXqI9EdVhC",
  );
  assert.equal(keys.postQuantum, undefined);
  const headers = await signedRequestHeaders(
    keys,
    "example.com",
    "POST",
    "/read",
    "",
  );
  assert.equal(headers[API_PQ_PUBLIC_KEY_HEADER], undefined);
  assert.equal(Object.keys(headers).length, 5);
});
