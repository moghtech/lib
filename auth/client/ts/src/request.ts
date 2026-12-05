// How a request to a mogh server is sent and how its failures are
// reported. `MoghAuthClient` sends its requests with these, and so do
// the clients of the apps for their own apis: every client then
// rejects with the same `RequestError`, which the UIs handle in one
// place for auth and app requests alike.

import {
  API_PQ_PUBLIC_KEY_HEADER,
  ML_DSA_RUNTIMES,
  POST_QUANTUM_SIGNATURE_REQUIRED,
  SIGNED_AT_ANOTHER_TIME,
  postQuantumSignaturesSupported,
  withoutSignatureHeaders,
  type RequestSigner,
} from "./signature.js";

/**
 * A failed request, as the promises of `MoghAuthClient` and
 * `fetchJson` reject.
 */
export type RequestError = {
  /**
   * The http status. `1` when the server wasn't reached (network /
   * CORS failure), or answered with a redirect which the request
   * doesn't follow: one carrying an api key or a signature, and every
   * request of `MoghAuthClient`.
   */
  status: number;
  /**
   * The error body: `{ error, trace }` (`{ error, error_description }`
   * for `tokenExchange`). `error` is always a string, as are `trace`'s
   * entries and `error_description`: a json body of another shape (eg.
   * the error of a proxy in front of the server) is reported like a body
   * which isn't json.
   */
  result: { error: string; trace?: string[] } & Record<string, unknown>;
  /**
   * Set when `result` is the server's own error body: json with a
   * string `error` and a `trace` list, as a mogh server answers. Not for
   * the error page of a proxy, nor for the `401` / `403` of an auth
   * gateway in front of the server: those say nothing about the
   * credentials the request was sent with.
   */
  server?: true;
  /** The caught error, if any. */
  error?: unknown;
};

/**
 * The credential a client sends with its requests:
 * - a JWT, sent as `Authorization`. A string is the shorthand
 *   of `{ jwt }`.
 * - an api key, sent as `X-API-KEY` / `X-API-SECRET`.
 * - a signing key, as a `RequestSigner` (`requestSigner`): every
 *   request is signed right before it is sent (`fetchSignedJson`), the
 *   key itself is never sent. It has no static headers:
 *   `credentialHeaders` gives none for it, `credentialSigner` gives
 *   the signer.
 *
 * A `jwt` is sent when set, otherwise the api key when both `key` and
 * `secret` are, otherwise nothing: the request then only carries the
 * session cookie (`credentials: "include"`). So the state of an app
 * client, `{ jwt, key, secret }` with the unused ones `undefined`, can
 * be passed as is.
 */
export type ClientCredential =
  | string
  | { jwt?: string | undefined }
  | { key: string; secret: string }
  | { sign: RequestSigner };

/**
 * The headers a request isn't sent on to wherever a redirect points
 * with (see `fetchResponse`): an api key, a request signature (which
 * no other host verifies anyway) and a JWT in `Authorization` (which
 * `fetch` drops on the way to another origin). With each of them a
 * `307` / `308` would send the body again.
 */
const NO_REDIRECT_HEADERS = [
  "x-api-key",
  "x-api-secret",
  "x-api-signature",
  "authorization",
];

/**
 * The headers which send `credential` (see `ClientCredential`): none
 * for a signing key, whose requests go through `fetchSignedJson` with
 * `credentialSigner`. Send a request with an api key through
 * `fetchJson` / `fetchResponse`, or with `redirect: "error"` (see
 * `fetchResponse`).
 */
export function credentialHeaders(
  credential: ClientCredential | undefined,
): Record<string, string> {
  if (!credential) return {};
  if (typeof credential === "string") return { authorization: credential };
  const { jwt, key, secret } = credential as {
    jwt?: unknown;
    key?: unknown;
    secret?: unknown;
  };
  if (typeof jwt === "string" && jwt) return { authorization: jwt };
  if (typeof key === "string" && key && typeof secret === "string" && secret) {
    return { "x-api-key": key, "x-api-secret": secret };
  }
  return {};
}

/** The signer of a signing key credential, `undefined` for the others. */
export function credentialSigner(
  credential: ClientCredential | undefined,
): RequestSigner | undefined {
  if (!credential || typeof credential !== "object") return undefined;
  const { sign } = credential as { sign?: unknown };
  return typeof sign === "function" ? (sign as RequestSigner) : undefined;
}

/**
 * What a request which got no response rejects with: `status: 1`, the
 * caught error and its causes as the `trace`.
 */
export function requestFailed(error: unknown): RequestError {
  return {
    status: 1,
    result: {
      error: "Request failed with error",
      trace: describeError(error),
    },
    error,
  };
}

/**
 * What a response other than `200` rejects with: the server's error
 * body when it has its shape (an object whose `error` is a string,
 * keeping only the string lines of its `trace`), otherwise the status
 * and the start of the body.
 */
export async function responseError(
  response: Response,
): Promise<RequestError> {
  const body = await readBody(response);
  if (!body.read) return bodyNotRead(response, body.error);
  const error = errorBody(body);
  if (error) {
    return {
      status: response.status,
      result: { ...error, trace: traceList(error.trace) },
      ...(Array.isArray(error.trace) ? { server: true as const } : {}),
    };
  }
  // Not an error of the server, eg. a proxy's 502 page,
  // or its json error of another shape.
  return {
    status: response.status,
    result: {
      error: statusMessage(response),
      trace: bodySnippet(body.text),
    },
  };
}

/**
 * The json body of a `200` response. Rejects with a `RequestError`
 * otherwise (`responseError`), also when the body can't be read or
 * isn't json: eg. the login page of an SSO proxy, or the app's own
 * `index.html` when the url points at the UI rather than the api.
 */
export async function responseJson<Res>(response: Response): Promise<Res> {
  if (response.status !== 200) throw await responseError(response);
  const body = await readBody(response);
  if (!body.read) throw bodyNotRead(response, body.error);
  if (body.parsed) return body.json as Res;
  throw {
    status: response.status,
    result: {
      error: "Invalid response body",
      trace: [...describeError(body.parseError), ...bodySnippet(body.text)],
    },
    error: body.parseError,
  } satisfies RequestError;
}

/**
 * Send a request with `fetch`, and resolve with its `200` response,
 * eg. to stream the body. Rejects with a `RequestError` otherwise:
 * `requestFailed` when no response came, `responseError` for another
 * status.
 *
 * A request carrying a credential (an api key `X-API-KEY` /
 * `X-API-SECRET`, a signature `X-API-SIGNATURE`, or a JWT in
 * `Authorization`) doesn't follow redirects, unless `init.redirect`
 * says otherwise: a redirect rejects with `status: 1`. One rule for
 * every credential. `fetch` outside a browser (node, Deno, a Komodo
 * Action) drops only `Authorization` (and the browser's cookies) on a
 * redirect to another origin, and sends the other headers on to
 * wherever it points: the login page of an SSO proxy in front of the
 * server, or the new address of a server which moved, would get the
 * api key. And whatever the header, a `307` / `308` sends the body
 * again, which carries secret values in the apps' apis.
 *
 * A url with credentials (`user:password@`) is refused before `fetch`
 * (`refuseUrlCredentials`), with an error which doesn't repeat them.
 */
export async function fetchResponse(
  input: string | URL,
  init?: RequestInit,
): Promise<Response> {
  refuseUrlCredentials(input);
  let response: Response;
  try {
    // Inside the `try`: invalid headers throw a TypeError
    // (`checkedHeaders`), before `fetch` would throw its own.
    response = await fetch(input, withRedirectPolicy(init));
  } catch (error) {
    throw requestFailed(error);
  }
  if (response.status !== 200) throw await responseError(response);
  return response;
}

/**
 * `init` with `redirect: "error"` when it carries a credential (an api
 * key, a signature or a JWT) and doesn't set `redirect` itself (see
 * `fetchResponse`).
 */
function withRedirectPolicy(
  init: RequestInit | undefined,
): RequestInit | undefined {
  if (!init) return init;
  // Checked whether or not the policy needs them: `fetch` then finds
  // nothing invalid to throw its own TypeError about.
  const headers = checkedHeaders(init.headers);
  if (init.redirect !== undefined) return init;
  if (!NO_REDIRECT_HEADERS.some((name) => headers.has(name))) return init;
  return { ...init, redirect: "error" };
}

/**
 * `init` read as `fetch` reads headers. An invalid header throws a
 * TypeError which names no header: the runtime's own message repeats
 * the header's value, which can be a credential (a token pasted with a
 * line break), and the error ends in the `trace` of a `RequestError`,
 * which UIs show and scripts log.
 */
function checkedHeaders(init: HeadersInit | undefined): Headers {
  try {
    return new Headers(init);
  } catch {
    throw new TypeError("A request header has an invalid name or value");
  }
}

/**
 * Send a request with `fetch`, and resolve with its json response.
 * Rejects with a `RequestError` on any failure (see `fetchResponse`
 * and `responseJson`), never with anything else.
 *
 * ```ts
 * const notes = await fetchJson<Note[]>(`${url}/read/ListNotes`, {
 *   method: "POST",
 *   body: JSON.stringify({}),
 *   headers: { "content-type": "application/json", authorization: jwt },
 * });
 * ```
 */
export async function fetchJson<Res>(
  input: string | URL,
  init?: RequestInit,
): Promise<Res> {
  return await responseJson<Res>(await fetchResponse(input, init));
}

/**
 * The error of a signed request which carries other credentials: an api
 * key, or an `Authorization` header holding a jwt (`authorizationHoldsJwt`).
 * The server would take those over the signature, and count what it
 * makes of them against the client: it is not sent.
 */
export const OTHER_CREDENTIALS =
  "The request carries other credentials (an Authorization header holding a jwt: the Bearer scheme, or no scheme; or an api key), which the server takes over the signature";

/**
 * The error of a request to a url with credentials (`user:password@`),
 * on every request path of the package (`refuseUrlCredentials`).
 * `fetch` refuses such a url, and its own error repeats the url,
 * password included, into the `RequestError` UIs show and scripts log.
 * The credentials of a proxy in front of the server go as an
 * `Authorization: Basic ...` header, which the server passes over next
 * to an api key or a signature.
 */
export const URL_CREDENTIALS =
  "The url carries credentials (user:password@), which fetch does not send: leave them out of the url, and pass a proxy's credentials as an `Authorization: Basic ...` header instead, which the server passes over next to an api key or a signature";

/**
 * Throws a `RequestError` (`status: 1`, `URL_CREDENTIALS`) for a url
 * with credentials, before `fetch` would throw its own error repeating
 * them. The url is read as `fetch` resolves it: against the page in a
 * browser (a protocol relative `//user:password@host` included).
 */
export function refuseUrlCredentials(url: string | URL): void {
  if (urlHasCredentials(url)) {
    throw requestFailed(new Error(URL_CREDENTIALS));
  }
}

/**
 * Whether an `Authorization` header value holds a jwt as the server
 * reads it (the Rust client's `signature::authorization_jwt`, which is
 * the server's own reading): the `Bearer` scheme in any case, or a
 * value without a scheme (no whitespace, an empty one included).
 * Another scheme (eg. the `Basic` credentials of a proxy in front of
 * the server) the server passes over next to a signature. A value with
 * a character other than a tab or visible ASCII the server refuses
 * before it looks at the signature, so it counts as one here.
 */
function authorizationHoldsJwt(value: string): boolean {
  if (/[^\t\x20-\x7e]/.test(value)) return true;
  const trimmed = value.trim();
  const space = trimmed.search(/[\t\n\f\r ]/);
  if (space < 0) return true;
  return trimmed.slice(0, space).toLowerCase() === "bearer";
}

/**
 * Whether `headers` carry a credential the server takes over a
 * signature: an api key (`X-API-KEY`, or its `X-API-SECRET`), or an
 * `Authorization` holding a jwt (`authorizationHoldsJwt`). Names are
 * matched in any case, each header on its own.
 */
function carriesOtherCredentials(headers: Record<string, string>): boolean {
  return Object.entries(headers).some(([name, value]) => {
    const lower = name.toLowerCase();
    return (
      lower === "x-api-key" ||
      lower === "x-api-secret" ||
      (lower === "authorization" && authorizationHoldsJwt(value))
    );
  });
}

/**
 * Send a request signed with a signing key (`sign`, see
 * `requestSigner`), and resolve with its `200` response. Rejects with a
 * `RequestError` otherwise, like `fetchResponse`, and never with
 * anything else: a key which doesn't parse, or a request no server
 * could accept, reject with `status: 1` and the reason as the `trace`.
 *
 * The body (a string or bytes, nothing else: it is sent exactly as
 * signed) is signed right before each attempt, with a new timestamp
 * and nonce. The signature is made before the request is sent, so the
 * time to connect (DNS, TCP and TLS of a new connection) counts
 * against the timestamp tolerance of the server, a second by default:
 * on a slow link the first request over a new connection can arrive
 * too late. The server tells so (`401`, `SIGNED_AT_ANOTHER_TIME`),
 * which it finds out before anything else and counts against nobody.
 * Then the request goes out once more, signed anew, over a connection
 * opened before it is signed: an unsigned `HEAD` to the url opens it,
 * which carries no credential of the server (at most the `Basic`
 * header of a proxy, below), and `init.signal` stops like the request.
 * Only once: any other answer, a second refusal included, is the
 * result.
 *
 * A signed request follows no redirect (`redirect: "error"`) and
 * carries no cookies (`credentials: "omit"`), unless `init` sets
 * either. The credentials the server takes over the signature are
 * refused (`OTHER_CREDENTIALS`): an api key, and an `Authorization`
 * holding a jwt (the `Bearer` scheme, or no scheme), in `init` or among
 * the headers of the signer. An `Authorization` of another scheme is
 * sent along: behind a proxy doing basic auth, pass its credentials as
 * `Authorization: Basic ...`, which the server passes over next to the
 * signature. A url with credentials (`user:password@`) is refused,
 * naming that header: `fetch` does not send one. The signature's own
 * headers among `init.headers` are dropped: the signer's replace them.
 *
 * Nothing is sent again with the other signature scheme: a server is
 * upgraded before its clients. But the two refusals which say the
 * scheme is the matter get a first line in their `trace` saying what
 * to do: a request signed with the Ed25519 key alone which the server
 * refuses (`401`, `POST_QUANTUM_SIGNATURE_REQUIRED`: the key is
 * enrolled, or the server takes nothing else), and a request signed
 * with both keys which a server before mogh_auth 12 refuses (`401
 * X-API-SIGNATURE is not a signature (64 bytes, base64)`). The server's
 * `error` stays as it is.
 */
export async function fetchSignedResponse(
  input: string | URL,
  init: RequestInit,
  sign: RequestSigner,
): Promise<Response> {
  const url = typeof input === "string" ? input : input.href;
  const method = sentMethod(init.method);
  const body = init.body ?? undefined;
  if (
    body !== undefined &&
    typeof body !== "string" &&
    !(body instanceof Uint8Array)
  ) {
    throw requestFailed(
      new Error(
        "A signed request body has to be a string or bytes, sent exactly as signed",
      ),
    );
  }
  let headers: Record<string, string>;
  try {
    // Inside the `try`: invalid headers throw a TypeError, which
    // rejects as a `RequestError` like `fetchResponse`'s.
    headers = headerRecord(init.headers);
  } catch (error) {
    throw requestFailed(error);
  }
  refuseUrlCredentials(url);
  if (carriesOtherCredentials(headers)) {
    throw requestFailed(new Error(OTHER_CREDENTIALS));
  }
  // The headers of the last attempt: whether it was signed with both
  // keys tells a refusal of the scheme apart.
  let signed: Record<string, string> = {};
  const attempt = async (): Promise<Response> => {
    try {
      signed = await sign({ method, url, body });
    } catch (error) {
      throw requestFailed(error);
    }
    // The signer's own headers (`requestSigner`'s `headers`) are sent
    // too.
    if (carriesOtherCredentials(signed)) {
      throw requestFailed(new Error(OTHER_CREDENTIALS));
    }
    try {
      return await fetch(url, {
        ...init,
        method,
        body,
        headers: { ...withoutSignatureHeaders(headers), ...signed },
        redirect: init.redirect ?? "error",
        credentials: init.credentials ?? "omit",
      });
    } catch (error) {
      throw requestFailed(error);
    }
  };
  let response = await attempt();
  if (response.status === 401 && (await refusedTimestamp(response))) {
    // Best effort, the request is sent anyway. The answer has no
    // body, the connection is there for the request to take. The
    // caller's signal stops it too (a proxy may hold it open): the
    // request then rejects as aborted.
    try {
      const warm = await fetch(url, {
        method: "HEAD",
        // A proxy doing basic auth lets it through to open the
        // connection the request takes.
        headers:
          headers.authorization !== undefined
            ? { authorization: headers.authorization }
            : undefined,
        redirect: "error",
        credentials: init.credentials ?? "omit",
        signal: init.signal,
      });
      await warm.arrayBuffer();
    } catch {
      // Not a failure of the request.
    }
    response = await attempt();
  }
  if (response.status !== 200) {
    throw await signedResponseError(response, signed);
  }
  return response;
}

/**
 * How a server before mogh_auth 12 refuses a request signed with both
 * keys: it takes the Ed25519 signature alone, and finds a signature of
 * 3373 bytes. A 12 server says this of a request without
 * `X-API-PQ-PUBLIC-KEY` only, and adds `HYBRID_SIGNATURE_WITHOUT_KEY`
 * when the signature is one of both keys.
 */
const NOT_AN_ED25519_SIGNATURE =
  "X-API-SIGNATURE is not a signature (64 bytes, base64)";

/**
 * What a 12 server adds to `NOT_AN_ED25519_SIGNATURE` for a signature
 * of both keys whose `X-API-PQ-PUBLIC-KEY` didn't arrive.
 */
const HYBRID_SIGNATURE_WITHOUT_KEY =
  "it is a hybrid signature, which comes with X-API-PQ-PUBLIC-KEY";

/**
 * `responseError` of the answer to a signed request (`signed`, its
 * headers), with a first `trace` line saying what to do when the
 * server refused how it was signed (see `fetchSignedResponse`).
 */
async function signedResponseError(
  response: Response,
  signed: Record<string, string>,
): Promise<RequestError> {
  const refused = await responseError(response);
  if (refused.status !== 401 || !refused.server) return refused;
  const hybrid = Object.keys(signed).some(
    (name) => name.toLowerCase() === API_PQ_PUBLIC_KEY_HEADER,
  );
  const hint = await signatureSchemeHint(refused.result.error, hybrid);
  if (!hint) return refused;
  return {
    ...refused,
    result: {
      ...refused.result,
      trace: [hint, ...(refused.result.trace ?? [])],
    },
  };
}

/**
 * What the client does about a `401` which refuses how a request was
 * signed (`hybrid`: with both keys), `undefined` for any other.
 */
async function signatureSchemeHint(
  error: string,
  hybrid: boolean,
): Promise<string | undefined> {
  if (!hybrid && error.startsWith(POST_QUANTUM_SIGNATURE_REQUIRED)) {
    let supported: boolean | undefined;
    try {
      supported = await postQuantumSignaturesSupported();
    } catch {
      // Unknown: the hint names both causes.
    }
    if (supported === false) {
      return `This client signed with the Ed25519 key alone: the WebCrypto of this runtime has no ML-DSA-65, which the signature of both keys needs. Send the requests of this key from a runtime which has it (${ML_DSA_RUNTIMES}), where mogh_auth_client signs with both keys by default, or give this client a signing key of its own which is not enrolled (where the server takes those)`;
    }
    return 'This client signed with the Ed25519 key alone: its signer is set to (scheme "ed25519"), or its keys have no ML-DSA-65 key. Sign with both keys: keys from signingKeys, and no scheme (or "hybrid")';
  }
  if (hybrid && error.startsWith(NOT_AN_ED25519_SIGNATURE)) {
    if (error.includes(HYBRID_SIGNATURE_WITHOUT_KEY)) {
      return "The request carried X-API-PQ-PUBLIC-KEY, which didn't reach the server: something in front of it drops the header (eg. a proxy with a limit on header size: the signature headers come to about 7.2 KB)";
    }
    return 'This client signed with both keys (Ed25519 and ML-DSA-65), which a server before mogh_auth 12 doesn\'t take: upgrade the server, or sign with the Ed25519 key alone until then (scheme "ed25519", an option of requestSigner and signedRequestHeaders)';
  }
  return undefined;
}

/**
 * `fetchSignedResponse`, resolving with the json of the `200` response
 * (`responseJson`). Rejects with a `RequestError` on any failure.
 *
 * ```ts
 * const sign = requestSigner(signingKeys(privateKey));
 * const notes = await fetchSignedJson<Note[]>(`${url}/read/ListNotes`, {
 *   method: "POST",
 *   body: JSON.stringify({}),
 *   headers: { "content-type": "application/json" },
 * }, sign);
 * ```
 */
export async function fetchSignedJson<Res>(
  input: string | URL,
  init: RequestInit,
  sign: RequestSigner,
): Promise<Res> {
  return await responseJson<Res>(await fetchSignedResponse(input, init, sign));
}

/**
 * Send a request with `credential` (see `ClientCredential`), and
 * resolve with its `200` response: the way every client sends its
 * requests, so the policy lives in one place.
 * - A signing key (`credentialSigner`): the request is signed
 *   (`fetchSignedResponse`), without cookies and following no
 *   redirect unless `init` sets either.
 * - Any other credential: its headers (`credentialHeaders`; a header of
 *   `init` of the same name wins) and the session cookie
 *   (`credentials: "include"`, unless `init` sets it), through
 *   `fetchResponse`: a request with an api key or a JWT follows no
 *   redirect.
 *
 * Rejects with a `RequestError` only, like both.
 *
 * ```ts
 * const response = await fetchResponseWithCredential(
 *   `${url}/terminal/execute`,
 *   { method: "POST", body, headers: { "content-type": "application/json" } },
 *   state,
 * );
 * ```
 */
export async function fetchResponseWithCredential(
  input: string | URL,
  init: RequestInit,
  credential: ClientCredential | undefined,
): Promise<Response> {
  const sign = credentialSigner(credential);
  if (sign) return await fetchSignedResponse(input, init, sign);
  let headers: Record<string, string>;
  try {
    // Invalid headers reject like `fetchResponse`'s.
    headers = headerRecord(credentialHeaders(credential), init.headers);
  } catch (error) {
    throw requestFailed(error);
  }
  return await fetchResponse(input, {
    ...init,
    headers,
    credentials: init.credentials ?? "include",
  });
}

/**
 * `fetchResponseWithCredential`, resolving with the json of the `200`
 * response (`responseJson`). Rejects with a `RequestError` on any
 * failure.
 *
 * ```ts
 * const notes = await fetchJsonWithCredential<Note[]>(
 *   `${url}/read/ListNotes`,
 *   {
 *     method: "POST",
 *     body: JSON.stringify({}),
 *     headers: { "content-type": "application/json" },
 *   },
 *   credential,
 * );
 * ```
 */
export async function fetchJsonWithCredential<Res>(
  input: string | URL,
  init: RequestInit,
  credential: ClientCredential | undefined,
): Promise<Res> {
  return await responseJson<Res>(
    await fetchResponseWithCredential(input, init, credential),
  );
}

/**
 * `headers` merged into one record of lowercase names, a later one
 * winning over an earlier one of the same name. Throws a TypeError
 * for an invalid header, as `fetch` would, without the header's value
 * (`checkedHeaders`).
 */
function headerRecord(
  ...headers: (HeadersInit | undefined)[]
): Record<string, string> {
  const record: Record<string, string> = {};
  for (const init of headers) {
    checkedHeaders(init).forEach((value, name) => {
      record[name] = value;
    });
  }
  return record;
}

/**
 * The method as `fetch` sends it, which the signature has to cover:
 * `fetch` spells these six in uppercase whatever their case, and
 * sends any other as given (methods are case sensitive).
 */
function sentMethod(method: string | undefined): string {
  const given = method ?? "GET";
  const upper = given.toUpperCase();
  return ["DELETE", "GET", "HEAD", "OPTIONS", "POST", "PUT"].includes(upper)
    ? upper
    : given;
}

/**
 * Whether the url carries credentials (`user:password@`), read as
 * `fetch` resolves it: against the page in a browser, so a protocol
 * relative `//user:password@host` counts too; outside one against any
 * origin, for the same reason.
 */
export function urlHasCredentials(url: string | URL): boolean {
  const page =
    typeof location !== "undefined" ? String(location.href ?? "") : "";
  for (const base of [undefined, page, "http://localhost/"]) {
    try {
      const parsed = new URL(url, base || undefined);
      return Boolean(parsed.username || parsed.password);
    } catch {
      // Relative, or the base isn't a url: the next one.
    }
  }
  return false;
}

/**
 * Whether a `401` refuses the request's timestamp
 * (`SIGNED_AT_ANOTHER_TIME`). Read from a clone: the response stays
 * readable for the rejection.
 */
async function refusedTimestamp(response: Response): Promise<boolean> {
  try {
    return (await response.clone().text()).includes(SIGNED_AT_ANOTHER_TIME);
  } catch {
    return false;
  }
}

// The parts below are shared with `tokenExchange`, whose errors have
// the OAuth shape. They aren't exported from the package.

/**
 * A readable message for a caught error and its causes.
 * `JSON.stringify` gives `{}` for an `Error`.
 */
export function describeError(error: unknown): string[] {
  const messages: string[] = [];
  let current = error;
  for (let depth = 0; depth < 5 && current != null; depth++) {
    if (current instanceof Error) {
      messages.push(
        [current.name, current.message].filter(Boolean).join(": "),
      );
      current = current.cause;
    } else {
      messages.push(String(current));
      break;
    }
  }
  const filtered = messages.filter(Boolean);
  return filtered.length ? filtered : ["Unknown error"];
}

export type Body =
  /** Reading the body failed. */
  | { read: false; error: unknown }
  | { read: true; text: string; parsed: true; json: unknown }
  | { read: true; text: string; parsed: false; parseError: unknown };

/** The response body, parsed when it is json. */
export async function readBody(response: Response): Promise<Body> {
  let text: string;
  try {
    text = await response.text();
  } catch (error) {
    return { read: false, error };
  }
  try {
    return { read: true, text, parsed: true, json: JSON.parse(text) };
  } catch (parseError) {
    return { read: true, text, parsed: false, parseError };
  }
}

/**
 * The parsed error body when it has the shape of the server's
 * errors: an object whose `error` is a string. Other json (the error of
 * a proxy / gateway, eg. `{ "error": { "code": 403 } }`) is not passed
 * on as is, it would break the declared shape of `RequestError.result`.
 */
export function errorBody(
  body: Body,
): (Record<string, unknown> & { error: string }) | undefined {
  if (!body.read || !body.parsed) return undefined;
  const { json } = body;
  if (!json || typeof json !== "object" || Array.isArray(json)) {
    return undefined;
  }
  const { error } = json as { error?: unknown };
  return typeof error === "string"
    ? (json as Record<string, unknown> & { error: string })
    : undefined;
}

/** The strings of `trace`, when it is a list. */
export function traceList(trace: unknown): string[] {
  return Array.isArray(trace)
    ? trace.filter((line): line is string => typeof line === "string")
    : [];
}

/** The start of a response body which isn't the expected json. */
export function bodySnippet(text: string): string[] {
  const snippet = text.replace(/\s+/g, " ").trim();
  if (!snippet) return [];
  return [snippet.length > 500 ? snippet.slice(0, 500) + "..." : snippet];
}

export function statusMessage({ status, statusText }: Response) {
  return `Request failed with status ${status} ${statusText}`.trim();
}

/** What a response whose body can't be read rejects with. */
function bodyNotRead(response: Response, error: unknown): RequestError {
  return {
    status: response.status,
    result: {
      error: "Failed to get response body",
      trace: describeError(error),
    },
    error,
  };
}
