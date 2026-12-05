# mogh_auth_client

Typescript client for a `mogh_auth_server` auth api: the request and
response types, a typed client, the login token store of the browser,
the passkey helpers, and the request helpers the apps' clients send
their own requests with.

```ts
import * as MoghAuth from "mogh_auth_client";

const auth = MoghAuth.MoghAuthClient(
  "https://example.com/auth",
  MoghAuth.LOGIN_TOKENS.jwt(),
);
const options = await auth.login("GetLoginOptions", {});
```

The second argument is the credential the client sends with its
requests (`MoghAuth.ClientCredential`):

- a JWT, sent as `Authorization`: a string, or `{ jwt }`.
- an api key, `{ key, secret }`, sent as `X-API-KEY` / `X-API-SECRET`.
  The server takes it for the manage requests open to api keys, eg.
  `GetUserId`, `DeleteApiKey`, and an admin's login provider / trusted
  issuer requests.

The client's requests follow no redirect, whatever the credential (see
[Redirects](#redirects-of-requests)).

A `jwt` is sent when set, otherwise the api key when both its parts are,
otherwise nothing (only the session cookie goes along). So an app client
passes the `{ jwt, key, secret }` it was created with as is.
`credentialHeaders(credential)` gives the same headers for the app's own
requests.

## Errors

Every request rejects with `{ status, result, error? }`
(`MoghAuth.RequestError`):

- `status` is the http status, or `1` when the server wasn't reached
  (network / CORS failure).
- `result` is the error body of the server: `{ error, trace }`, where
  `error` is always a string and `trace` a list of strings. When the body
  isn't json (eg. a proxy's `502` page), or is json of another shape (eg.
  a gateway's `{"error":{"code":403}}`), `error` names the status and
  `trace` holds the start of the body. A `200` with an invalid body
  rejects with `Invalid response body`.
- `server` is `true` when `result` is the server's own error body (json
  with a string `error` and a `trace` list). Not for the error page of a
  proxy, nor for the `401` / `403` of an auth gateway in front of the
  server: those say nothing about the credentials the request was sent
  with.
- `error` is the caught error, if any.

`isReauthenticationRequired(e)` tells whether a manage request needs the
user to log in again. It takes anything that was caught, never throws,
and is `false` for any other value.

`tokenExchange` rejects the same way, with the OAuth error
`{ error, error_description }` as `result`. A body which isn't an OAuth
error is `server_error`, with the status and the start of the body as
`error_description`. `temporarily_unavailable` means retry later: `429`
after too many failed requests, `503` while a login provider or trusted
issuer of the token's issuer can't be loaded.

## Requests of the app's own api

The apps' clients send their requests the same way, so a UI handles the
failures of auth and app requests alike, and the rules above live in one
place:

```ts
const notes = await MoghAuth.fetchJson<Note[]>(`${url}/read/ListNotes`, {
  method: "POST",
  body: JSON.stringify({}),
  headers: { "content-type": "application/json", authorization: jwt },
});
```

- `fetchJson<Res>(input, init)` sends the request with `fetch` and
  resolves with the json of a `200`. It rejects with a `RequestError` on
  any failure, never with anything else.
- `fetchResponse(input, init)` resolves with the `200` response itself,
  eg. to stream its body, and rejects like `fetchJson`.
- `fetchJsonWithCredential<Res>(input, init, credential)` (and
  `fetchResponseWithCredential`) send the request with a
  `ClientCredential`, the way `MoghAuthClient` sends its own: signed
  with a signing key (`fetchSignedJson`), otherwise with the
  credential's headers (`credentialHeaders`, a header of `init` of the
  same name wins) and the session cookie (`credentials: "include"`
  unless `init` sets it). An app client passes its state (`{ jwt, key,
  secret }`, or `{ sign }`) as is.
- For a response fetched another way: `responseJson(response)` (the json
  of a `200`, or the rejection), `responseError(response)` (what a status
  other than `200` rejects with) and `requestFailed(error)` (what a
  request which got no response rejects with).
- A url with credentials (`https://user:password@...`) is refused by
  every request of the package before `fetch` (`status: 1`), with an
  error which doesn't repeat them: `fetch` refuses such a url, and its
  own error repeats it, password included. Pass a proxy's credentials as
  an `Authorization: Basic ...` header instead (next to an api key or a
  signature, the server passes it over).

### Redirects of requests

`fetchJson` and `fetchResponse` send a request carrying a credential (an
api key `X-API-KEY` / `X-API-SECRET`, a signature, or a JWT in
`Authorization`) with `redirect: "error"`, unless its `init` sets
`redirect` itself: a redirect then rejects with `status: 1` instead of
being followed. One rule for every credential. `fetch` outside a browser
(node, Deno, Bun, a Komodo Action) drops only `Authorization` (and the
browser's cookies) on a redirect to another origin, and sends every
other header on to wherever the redirect points: the login page of an
SSO proxy in front of the server, or the new address of a server which
moved, would get the api key. And whatever the header, a `307` / `308`
sends the body again, which carries secret values in the apps' apis. A
proxy that redirects api calls (eg. http to https) so fails visibly. A
request with a credential sent with plain `fetch` should pass
`redirect: "error"` too.

`MoghAuthClient` follows no redirect at all, whatever the credential,
`tokenExchange` included: the bodies it sends carry passwords
(`LoginLocalUser`, `UpdatePassword`), 2fa codes and provider tokens
(`subject_token`), which a `307` / `308` would send on. The auth api
never redirects these requests, so a redirect (a proxy, a server which
moved) rejects with `status: 1`; the login of an external provider is a
navigation of the browser, which isn't affected.

## Signed requests

A client holding the private key of a signing key signs its requests
instead of sending a credential: the scheme `mogh_auth_server` verifies,
signatures over the host, method, path, a timestamp, a nonce and the
sha256 of the body (the same ones `mogh_auth_client`'s Rust `signature`
module makes). The private key never leaves the client. It runs on
WebCrypto, so it works in node (22 or later), Deno, Bun and the browser
alike, as far as each has the algorithms (see
[Post-quantum signatures](#post-quantum-signatures)).

```ts
import {
  MoghAuthClient,
  fetchSignedJson,
  requestSigner,
  signingKeys,
} from "mogh_auth_client";

const privateKey = process.env.SIGNING_KEY;
if (!privateKey) throw new Error("SIGNING_KEY is not set");
// Parsed once: pkcs8 pem or base64 der, or a raw key of 32 bytes.
const keys = signingKeys(privateKey);
const sign = requestSigner(keys, { address: url });
const notes = await fetchSignedJson<Note[]>(`${url}/read/ListNotes`, {
  method: "POST",
  body: JSON.stringify({}),
  headers: { "content-type": "application/json" },
}, sign);

// The auth api, signed the same way.
const auth = MoghAuthClient(`${url}/auth`, { sign });
```

- `signingKeys(privateKey, { inline })` parses the key and derives its
  public key (`publicKey`, base64 spki der: the form the server
  stores). The forms are mogh_pki's: pkcs8 pem (`openssl genpkey
  -algorithm ed25519`), the base64 der of its body, or raw bytes (a
  value of 32 characters or fewer is the seed itself, zero padded).
  `inline: true`, for a key a person writes down, refuses a raw value
  shorter than 32 bytes. A value reading like the path of a key file is
  refused, as is a key of another algorithm. The key is a string:
  anything else (in plain javascript, the `Buffer` of a key file read
  without an encoding) rejects with a `TypeError` saying to read it as
  text (`readFileSync(path, "utf8")`). `generateSigningKey()` makes a
  new pair.
- `requestSigner(keys, { address, host, headers, scheme })` signs each
  request for the host of its url and its path and query, as they are
  sent, with both keys where it can (`scheme`, see
  [Post-quantum signatures](#post-quantum-signatures)). With
  an `address` (the server's: every request url has its origin and a
  path at or below its path) it signs the path after it, the one the
  server receives where a proxy in front of it strips a prefix. Paths
  are taken as `fetch` sends them (`/app/x/../read` is `/app/read`, `{`
  is `%7B`), not as the text of the url. `headers` are sent along
  unsigned.
- `fetchSignedJson(input, init, sign)` (and `fetchSignedResponse`) send
  the request signed right before it goes out, with `redirect: "error"`
  and `credentials: "omit"` unless `init` sets them. The body has to be
  a string or bytes: it is sent exactly as signed. When the server
  refuses the timestamp (`401`, `SIGNED_AT_ANOTHER_TIME`: a new
  connection took longer than its tolerance, a second by default), the
  request goes out once more, signed anew, over a connection an
  unsigned `HEAD` opened first (`init.signal` stops it too). A request
  carrying a credential the server takes over the signature is refused
  (`OTHER_CREDENTIALS`): an api key, or an `Authorization` holding a jwt
  (the `Bearer` scheme, or no scheme). An `Authorization` of another
  scheme is sent along: behind a proxy doing basic auth, pass its
  credentials as `Authorization: Basic ...` (a `user:password@` in the
  url is refused, `fetch` does not send one), and the server passes the
  header over next to the signature.
  Failures reject with a `RequestError` like `fetchJson`: a key which
  doesn't parse rejects with `status: 1` and the reason as the `trace`,
  never repeating the key.
- `MoghAuthClient(url, { sign })` signs its manage requests, which the
  server takes like an api key's. `credentialHeaders` gives no headers
  for a signer, `credentialSigner` gives the signer.
- The pieces, for a client sending requests its own way:
  `signedRequestHeaders(keys, host, method, pathAndQuery, body, {
  scheme })` makes the headers (`X-API-PUBLIC-KEY`,
  `X-API-PQ-PUBLIC-KEY` when signed with both keys, `X-API-HOST`,
  `X-API-TIMESTAMP`, `X-API-NONCE`, `X-API-SIGNATURE`:
  `SIGNED_REQUEST_HEADERS`), `signedRequestHeadersForUrl` takes the
  host and path from a url, `signRequestHybrid` / `hybridSignedMessage`
  sign and spell the message of both keys, `signRequest` /
  `signedMessage` those of the Ed25519 key alone, `urlHost` derives the
  host a request is signed for (`example.com`, `10.0.0.5:9120`),
  `randomNonce` makes a nonce. Make the headers with these rather than
  by hand: the server verifies exactly what they sign.

### Post-quantum signatures

A quantum computer large enough would find the Ed25519 private key from
its public key, and sign as the client. So every signing key has a
second key, an ML-DSA-65 key (FIPS 204) derived from the same private
key (as `mogh_pki` derives it: nothing new to keep or hand out), and the
client signs each request with both. The server (mogh_auth 12 or later)
verifies both, and keeps the fingerprint of the ML-DSA-65 key with the
signing key: the key is then **enrolled**, and the server takes no
request of it signed with the Ed25519 key alone any more (the default
policy, `Types.PostQuantumSignatures.Enrolled`, see the server's README).

- `signingKeys` derives the ML-DSA-65 key where the runtime's WebCrypto
  has ML-DSA-65 (`keys.postQuantum`: its public key and `fingerprint`),
  and requests are then signed with both keys (scheme `"hybrid"`): six
  headers, `X-API-PQ-PUBLIC-KEY` (2632 characters) and an
  `X-API-SIGNATURE` of 4500. That is about 7.2 KB of headers per
  request: a reverse proxy in front of the server which caps a header
  line or the request headers below 8 KB has to allow more. Where the
  runtime has no ML-DSA-65, `keys.postQuantum` is `undefined`, and
  requests are signed with the Ed25519 key alone (scheme `"ed25519"`:
  five headers, what servers before 12 take).
  `postQuantumSignaturesSupported()` tells which, found out once by
  trying the algorithm (never by the version of the runtime). Only an
  error which says the runtime lacks the algorithm (`NotSupportedError`,
  or the `TypeError` of the unknown `raw-seed` key format) counts as
  "no": any other failure rejects, it never quietly signs with one key.
- Runtimes with ML-DSA-65 in WebCrypto: Node.js since 24.7 (per its
  docs, built with OpenSSL 3.5 or later; it prints an experimental
  warning on first use), Deno (2.9.8 tested) and Chromium (159, as
  Playwright 1.65 ships it, tested). Check the browsers you support.
- The scheme can be forced, on `requestSigner(keys, { scheme })` (and
  `signedRequestHeaders` / `signedRequestHeadersForUrl`): `"ed25519"`
  signs with the Ed25519 key alone, for a server before 12 (which
  refuses the six headers with `401 X-API-SIGNATURE is not a signature
  (64 bytes, base64)`); `"hybrid"` signs with both and rejects where the
  runtime has no ML-DSA-65, rather than sign with one key.
- Nothing is sent again with the other scheme: upgrade the server first.
  `fetchSignedJson` adds a first line to the `trace` of the two
  refusals which are about the scheme: a request signed with the Ed25519
  key alone which the server refuses (`401`,
  `POST_QUANTUM_SIGNATURE_REQUIRED`: the key is enrolled, or the server
  takes nothing else) says why this client signed that way and what to
  do about it (below), and a request signed with both keys which an old
  server refuses points at `scheme: "ed25519"`. The server's `error`
  stays as it is.
- A key used from several clients: the first request any of them signs
  with both keys enrolls it, and from then on every client has to sign
  with both. Keep a key which must stay usable from a client without
  ML-DSA-65 (an older client, a runtime without it) signing with the
  Ed25519 key alone everywhere (`scheme: "ed25519"`), or give that
  client a key of its own. A server whose policy is `optional` takes
  both from an enrolled key. To take an enrollment back, delete the
  key and register it again.
- Registering a key enrolled from the start: `hybridPublicKey(keys)` is
  the public key followed by the fingerprint of its ML-DSA-65 key
  (`<public key>.<fingerprint>`, 105 characters, as `mogh_pki`'s key CLI
  prints it), which `CreateSigningKey` takes as the `public_key`.
  `generateSigningKey()` returns it too (`hybridPublicKey`, and
  `postQuantumFingerprint`) where the runtime has ML-DSA-65. Only the
  holder of the private key can tell the fingerprint: print it where
  the key is.
- A key pair the server generates (`CreateSigningKey` without a
  `public_key`, mogh_auth 12.1 or later) is enrolled from the start.
  For a client without ML-DSA-65, make the pair with
  `generateSigningKey()` and register its `publicKey` alone: the key
  is then taken with the Ed25519 signature alone until its first
  request signed with both keys (not where the server's policy is
  `required`).

## Login tokens

`LOGIN_TOKENS` keeps the tokens of the signed in users in `localStorage`
(key `mogh-auth-tokens-v1`).

- The stored tokens are shared by every tab of the origin: a login or a
  logout in one tab applies to all of them. Every call reads the latest
  stored state, so tabs never undo each other's changes.
- The current user is kept per tab. A tab starts with the user chosen
  last (in any tab), and only changes it by its own `add_and_change`,
  `change` or `remove`. Signing in another user or switching the user
  in one tab leaves the other tabs with their user, so a tab never
  starts sending the token of another user than the one it shows.
- When a tab's user signs out in another tab, that tab is signed out:
  `jwt()` gives `""`. It resumes when the user signs in again.
- `LOGIN_TOKENS.subscribe(listener)` calls `listener` after a change in
  this or another tab, eg. to show the login page and drop the cached
  data when the user signed out in another tab. It fits React's
  `useSyncExternalStore(LOGIN_TOKENS.subscribe, LOGIN_TOKENS.jwt)`.
- Apps served from the same origin (several apps behind one host, or
  `localhost` in development) share the default key. Give each app its
  own store with `createLoginTokens({ key: "my-app-tokens" })`, unless
  it uses the auth pages and hooks of `mogh_ui`: they always use the
  default `LOGIN_TOKENS`, so the app has to use it too (a store of its
  own would stay empty after every login).
- Where `localStorage` is unavailable (in node, or in a browser blocking
  site data, eg. in an iframe with third party cookies blocked), the
  tokens are kept in the page's memory instead, so the user can still
  log in: the login lasts until the page is closed or reloaded, and
  other tabs don't see it. A blocked `localStorage` is warned about
  once. So `LOGIN_TOKENS` is always a store, never `undefined`.
- The storage is read on first use, not on import: importing the
  package (eg. for the client in node, where reading `localStorage`
  warns) touches no storage.

## Refused tokens

Every request with a token the server refuses counts against its per IP
auth rate limit, which logging in shares. So a token the server refused
is never sent again, by any caller: the app's client and the auth and
supporter hooks of `mogh_ui` share the one latch of `LOGIN_TOKENS`.

```ts
const jwt = MoghAuth.LOGIN_TOKENS.sendableJwt();
if (!jwt) return showLoginPage();
try {
  return await MoghAuth.MoghAuthClient(url, jwt).manage("GetUserId", {});
} catch (e) {
  if (MoghAuth.isTokenRefusal(e, [401, 403])) {
    MoghAuth.LOGIN_TOKENS.refuse(jwt);
  }
  throw e;
}
```

- `isTokenRefusal(e, refusedOn = [401])` tells whether a failed request
  is the server refusing the token: a status of `refusedOn` with the
  server's own error body (`RequestError.server`), not the `401` / `403`
  of a proxy or an auth gateway in front of it. Pass `[401, 403]` for a
  request whose `403` also means that the session is over (`GetUserId`,
  an app's `GetUser`), rather than a missing permission.
- `LOGIN_TOKENS.refuse(jwt)` notes the refusal. `sendableJwt()` gives
  this tab's token unless it was refused (`""` then), `isRefused(jwt)`
  checks a given token.
- `subscribeRefusals(listener)` calls `listener` on each new refusal, eg.
  to show the login page. The `subscribe` listeners are called too, so
  `useSyncExternalStore(LOGIN_TOKENS.subscribe, LOGIN_TOKENS.sendableJwt)`
  re-renders.
- Refusals are kept per tab, until the page is reloaded. A new login
  gives a new token, which is sent.

## Passkeys

```ts
navigator.credentials
  .get(MoghAuth.Passkey.prepareRequestChallengeResponse(challenge))
  .then((credential) =>
    auth.login("CompletePasskeyLogin", {
      credential: MoghAuth.Passkey.credentialToJSON(credential),
    }),
  );
```

`credentialToJSON` base64url encodes the binary fields of the credential
where the browser (or a password manager extension) has no
`PublicKeyCredential.toJSON`. The client applies it to
`CompletePasskeyLogin` and `ConfirmPasskeyEnrollment` itself.

## Redirects

`safeBackto()` gives the `backto` query of the login page when it is a
path on the current origin, otherwise `/`. Check `backto` with it before
navigating there after a login. The result is a normalized path which
never starts with `//`, even for input like `/.//evil.example`, so it
can be passed to `location.replace` or a router as is.

`externalLogin` uses it too: started on the login page itself (`/login`
or `/login/`, not other paths starting with it like
`/login-providers/:id`), the provider sends the user back to the checked
`backto`, from anywhere else back to the current page.

## Development

```sh
npm run build   # tsc, into dist
npm test        # build, then the node tests in test/
```

`src/types.ts` is generated from the rust types:
`node auth/client/ts/generate_types.mjs` (needs `typeshare`), which
fails when typeshare fails.
