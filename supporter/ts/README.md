# Mogh Supporter - Typescript

Verifies Mogh supporter keys in the browser, offline. A key unlocks
nothing, every feature stays free: a valid key only makes the topbar
show a supporter badge instead of the "Become a supporter" button. A
bad key means no badge, never an error. The server side is the
[Rust crate](../rs), which verifies the key in use too and answers
`GetSupporterKey` only for one which verifies; nothing here talks to
mogh.tech at runtime.

[mogh_ui](../../ui) has the React side built on this package:
`setSupporterUrl`, `useSupporterBrand` + `SupporterBadge` for the
topbar, and `SupporterKeyConfig`, the settings section where admins
paste a key and set an organization's branding. The Rust crate serves
the api they talk to.

## The client

```ts
import { MoghSupporterClient } from "mogh_supporter";

const client = MoghSupporterClient(`${origin}/supporter`, jwt);
// Every user, for the badge.
const key = await client.read("GetSupporterKey", { nonce });
// Admins, for the settings.
const info = await client.read("GetSupporterKeyInfo", {});
await client.write("SetSupporterKey", { key: pasted });
await client.write("DeleteSupporterKey", {});
// An organization's branding: read by every user, set by admins.
const branding = await client.read("GetSupporterBranding", {});
await client.write("SetSupporterBranding", {
  branding: { icon: "/logo.png", icon_height: 28, replace_home: true },
});
```

The requests and responses are typed from the Rust crate
(`Types`, generated with typeshare: `node generate_types.mjs` from a
checkout, then `npm run build`), and `SupporterReadResponses` /
`SupporterWriteResponses` map each request to its response. A failed
request rejects with `{ status, result: { error, trace } }`, like
`mogh_auth_client`'s; `status: 1` means the server wasn't reached.
The generated enums are const objects with a union type, so a value
compares with its string: `info.source === "Stored"`.

## Verifying by hand

`useSupporter` of mogh_ui does this. Without it:

```ts
import { newNonce, verifySupporterKey } from "mogh_supporter";

// 1. A fresh nonce for every request: never one from an earlier
//    response or from storage.
const nonce = newNonce();
// 2. The key in use, signed for it.
const response = await client.read("GetSupporterKey", { nonce: nonce.encoded });
// 3. `null` means no badge, whatever the reason (logged with
//    `console.debug`). Keep the result in memory, not in storage.
const supporter = await verifySupporterKey({
  app: "komodo",
  releaseDate: RELEASE_DATE,
  // The app's own root keys of mogh.tech, hardcoded.
  rootKeys: SUPPORTER_ROOT_KEYS,
  nonce,
  response,
});
if (supporter) {
  // supporter.name, supporter.tier (individual / organization /
  // sponsor), supporter.since, supporter.covers, supporter.id
}
```

`verifySupporterKey` checks, in this order, and stops at the first
failure:

1. The response decodes: all four fields base64url without padding,
   `payload_sig` 64 bytes, `instance_public_key` 32, `nonce_sig` 64,
   `payload` at most 4 KiB. A key with a post-quantum signature
   answers with three fields more, all of them or none:
   `payload_sig_post_quantum` 3309 bytes,
   `instance_public_key_post_quantum` 1952, `nonce_sig_post_quantum`
   3309.
2. The payload's `k` names a root key in `rootKeys`. Nothing else of
   the payload is trusted yet. `rootKeys` is read as a whole: while
   an entry is no root key, no key verifies ("The root key at
   position 2 of this build is not valid").
3. The root key verifies `payload_sig` over
   `payload || instance_public_key`, and for a key with a post-quantum
   signature over `payload || instance_public_key || F`, where `F` is
   the SHA-256 of the SPKI DER of `instance_public_key_post_quantum`.
   A root key given with its ML-DSA-65 key takes only a key with a
   post-quantum signature, and verifies `payload_sig_post_quantum`
   over the same bytes too.
4. The payload, now trusted, has `v` 1, or 2 for a key with a
   post-quantum signature, and `a` this app.
5. The instance key verifies `nonce_sig` over
   `UTF-8("{app}-supporter-v1") || nonce || SHA-256(payload)` for the
   nonce this page drew. A captured response, or a proxy without the
   instance private key, verifies for no other nonce. Under a root key
   given with its ML-DSA-65 key, `instance_public_key_post_quantum`
   verifies `nonce_sig_post_quantum` over the same bytes too.
6. `releaseDate` is at most `c`, the last release date the key covers.
7. `i`, the key's id, is not in `revoked`.

`checkSupporterKey` is the same with the reason thrown instead of
logged, for tests.

## Post-quantum signatures

A quantum computer finds the private key of an Ed25519 public key,
and the root public keys are in the source of each app: whoever has
one signs a supporter key for any name, on every release which trusts
the root. So a root key can sign with an ML-DSA-65 key (FIPS 204) too,
and how the app gives the root key decides what a key needs, never
the response:

| The root key is given | A key without a post-quantum signature | A key with one |
| --- | --- | --- |
| as its Ed25519 key alone | verifies by the Ed25519 signatures | verifies by the Ed25519 signatures: this build does not know the root's ML-DSA-65 key |
| with its ML-DSA-65 key | no badge: "The key has no post-quantum signature, which the root key ... requires here" | verifies by the Ed25519 and the ML-DSA-65 signatures, of the root and of the nonce |

The [Rust crate](../rs) has the format, and the same table for the
server. Both signatures of each pair have to verify, so the Ed25519
ones keep what they give today whatever becomes of ML-DSA-65. The
payload's `k` picks the root, so the table holds root by root: a
release takes nothing a quantum computer could sign once every root
key it lists is given with its ML-DSA-65 key. `checkRootKeys` refuses
a list in which only some are.

## Branding

The key of an organization or sponsor can be shown the organization's
way, with the `SupporterBranding` admins set on the instance: `icon`
(an image url, a path on the app, or an uploaded image as a
`data:image/...;base64,` url), `icon_height` and `icon_width` in
pixels (unset, the height is 20, `DEFAULT_ICON_HEIGHT`, and the width
follows the image's proportions), `replace_home`,
which shows icon and name in place of the app's home button instead
of as a badge, `hide_name`, which leaves the name out for an icon
which includes it, `uppercase_name`, which shows the name in capital
letters, and `link`, a web address a click on the badge opens in a
new tab instead of the Mogh supporter page. `useSupporterBrand` of mogh_ui does this. Without
it:

```ts
import { supporterBrand } from "mogh_supporter";

const branding = await client.read("GetSupporterBranding", {});
// `null` unless `supporter` is a verified organization's or
// sponsor's key: the branding alone shows nothing.
const brand = supporterBrand(supporter, branding);
if (brand) {
  // brand.name, brand.tier, brand.icon, brand.iconWidth,
  // brand.iconHeight, brand.link, brand.replaceHome, brand.hideName,
  // brand.uppercaseName
}
```

`brand.hideName` is only ever set with an icon, which then stands for
the name: keep the name as the icon's text (`alt`), and show it again
if the icon fails to load.

`supporterBrand` checks the branding again and drops an icon or a
size which is not valid, so what it returns can be rendered: the icon
only ever as the `src` of an `<img>`, where neither a url nor an svg
runs a script. For a form, `brandingProblem` (with
`brandingIconProblem` and `brandingSizeProblem` for a single field)
says why the server would refuse a branding, `normalizeBranding` is
the branding as it is sent, and `iconDataUrl(file)` turns an image a
user picked into the `data:` url an icon is kept as, rejecting other
types than `ICON_MEDIA_TYPES` (png, jpeg, gif, webp, svg) and more
than `MAX_ICON_BYTES` (256 KiB). The limits (`MIN_ICON_SIZE`,
`MAX_ICON_WIDTH`, `MAX_ICON_HEIGHT`, `MAX_ICON_URL_LENGTH`) are the
Rust crate's, which checks again.

## What the app embeds

- `rootKeys` (`RootKeys`): the root public keys which sign this
  app's supporter keys, each the Ed25519 public key as base64 SPKI
  DER (60 characters), or, for a root which signs with ML-DSA-65 too,
  that key, a `.`, and the ML-DSA-65 public key as base64 SPKI DER
  (2693 characters in all, one string): given this way, the root
  takes only keys with a post-quantum signature.
  `rootKeyIsPostQuantum` says which an entry is. The id of a key is
  derived from its Ed25519 key (`rootKeyId`), never declared, and is
  the same either way. They are app-specific and this package ships
  none: the app hardcodes its own, eg. as a frozen
  `SUPPORTER_ROOT_KEYS`. The keys are given by Mogh. Rotation adds an
  entry, given the same way as the others, and removes the old one a
  few releases later; several may be trusted at once. Either every
  root key is given with its ML-DSA-65 key, or none is: a key names
  its root, so under one root key given as its Ed25519 key alone, a
  quantum computer signs supporter keys the app takes, whatever the
  other entries require. The app's server hardcodes the same keys
  (the Rust crate's `supporter_root_keys`) and serves a key only when
  it verifies under them: keep the two in step.
  The list is read as a whole: while an entry is no root key (a key
  copied short, a space before the `.`, a placeholder), no supporter
  key verifies, with the position of the entry and the reason. Passed
  over, such an entry would leave what the others say, which may be
  less than the app meant: next to an entry of the same root given as
  its Ed25519 key alone, keys signed with Ed25519 alone would verify.
  An ML-DSA-65 key under which anyone signs is no root key either
  (`isWeakPostQuantumKey`: under a zeroed placeholder, a signature
  made of public values alone verifies for every message), as a
  point of small order is none for Ed25519.
  `checkRootKeys` checks a list in a test of the app: every entry is
  a key (a canonical point of the curve, not of small order, as the
  Rust crate's `check_root_keys` checks, alone or with an ML-DSA-65
  key), listed once, one way or the other, all with an ML-DSA-65 key
  or none, and none is the fixture's test root or has its ML-DSA-65
  key, which are public. It resolves to their ids.
- `REVOKED`, the default `revoked`: key ids as lowercase hyphenated
  UUIDs.
- `releaseDate`: the `YYYY-MM-DD` the release was published. Never
  the current date, nor the day of the build: a key keeps working on
  every release it covered, forever, so the comparison is against the
  release, not the clock. It is part of the source, the `releaseDate`
  of the app's package.json, read with `mogh_supporter/vite` (below).
- `app`: `komodo` or `cicada`.

The revocation list ships with this package, so a revocation is a
release of it, picked up by the apps with the bump. A root key
rotation is a change of the app.

## The release date

The app keeps its release date next to its version, in its
package.json (`"releaseDate": "2026-10-09"`), and its vite config
hands it to the UI with `mogh_supporter/vite`, which loads nothing of
the browser side:

```ts
// vite.config.ts
import { defineConfig } from "vite";
import { releaseDate } from "mogh_supporter/vite";
import packageJson from "./package.json";

export default defineConfig(({ mode }) => ({
  define: {
    __RELEASE_DATE__: JSON.stringify(releaseDate({ mode, packageJson })),
  },
}));
```

The UI declares the constant (`declare const __RELEASE_DATE__:
string;`) and passes it as `releaseDate`. `releaseDate({ mode,
packageJson })` is the package.json's `releaseDate` in every mode,
and throws for one which is no `YYYY-MM-DD` date of the calendar.
Without one a production build (`vite build`) fails, rather than
take the day of the build; the dev server and tests (any other mode)
fall back to today.

Releasing: bump `version` and `releaseDate` together, in the same
commit, to the day the release is published. As the date is in the
source, a rebuild of a release (a refreshed base image, an image a
user builds for their architecture, a pipeline run again) keeps it,
and a key which covered the release keeps its badge there. The build
environment sets nothing.

## Browser support

The signatures and hashes (Ed25519 and SHA-256) are checked with the
page's WebCrypto (`crypto.subtle`) where it does Ed25519, and
otherwise in JavaScript, with
[`@noble/ed25519`](https://github.com/paulmillr/noble-ed25519) and
[`@noble/hashes`](https://github.com/paulmillr/noble-hashes). Both
give the same verdict, so the badge shows wherever the server serves
the key:

- Browsers give WebCrypto to a secure context only: a page served
  over https, or from localhost. An install reached over plain http
  from another host, eg. `http://192.168.1.10:9120` (a LAN install
  without TLS, which Komodo and Cicada allow by default), has none.
  `crypto.getRandomValues`, which draws the nonce, works anywhere.
- Browsers before Chrome 137, Safari 17 and Firefox 130 have
  WebCrypto without Ed25519.

One function makes the choice, once per page: a WebCrypto which
verifies RFC 8032's first test vector is used, anything else leaves
the work to JavaScript. The `subtle` option of `checkSupporterKey` /
`verifySupporterKey` (and of `rootKeyId`, `findRootKey`,
`checkRootKeys`) overrides it: a WebCrypto to use as given, or `null`
for the JavaScript implementation. The tests run every verdict
through both, and crafted signatures too.

The ML-DSA-65 signatures are verified in JavaScript in every browser,
with [`@noble/post-quantum`](https://github.com/paulmillr/noble-post-quantum):
WebCrypto has ML-DSA only in the newest browsers, and one
implementation everywhere gives one verdict everywhere. A
verification takes about a millisecond, and a page verifies two, once
per load. Only public data is handled: the browser holds no key.

The JavaScript verification follows RFC 8032's rules rather than
noble's default ZIP-215 ones (`zip215: false`): it refuses non
canonical encodings, small order public keys and an `S` of the group
order or more, close to the Rust crate's `verify_strict`. Under
ZIP-215 a signature of a small order key verifies for any message,
which the WebCrypto specification refuses too (`tests/crypto.test.ts`
checks both implementations, WebCrypto as Node has it).

## Dependencies

- `@noble/ed25519` and `@noble/hashes`: the JavaScript Ed25519,
  SHA-256 and SHA-512 above, for pages without WebCrypto Ed25519.
  Small, without dependencies of their own, and widely used:
  `@noble/hashes` was audited (Cure53, 2022); `@noble/ed25519` 3 is a
  rewrite of the audited version 1, tested against the audited
  `@noble/curves`. Only Ed25519 verification and SHA-2 are used:
  about 9 KB gzipped (17 KB minified) in the example app's bundle.
  Both are pinned to exact versions, because they decide what the
  badge shows: an update is a change of this package, made on purpose
  (read the release, bump the pin, run the tests), never one a fresh
  install picks up on its own.
- `@noble/post-quantum`: the JavaScript ML-DSA-65 verification
  above, by the author of the other two, on `@noble/hashes` (SHA-3)
  and `@noble/curves`. Only `ml_dsa65.verify` is used: about 9 KB
  gzipped (23 KB minified) more in an app's bundle. Pinned to an exact
  version like the other two. It has no independent audit of its own
  that this package relies on: it is checked here against signatures
  made by aws-lc (the Rust crate), Go and WebCrypto
  (`../test_vectors.json`, `tests/post_quantum.test.ts`), and a key is
  never taken on the ML-DSA-65 signature alone, the Ed25519 one has to
  verify too.
- `mogh_auth_client`: `fetchJson` sends the client's requests, so a
  failed one rejects with its `RequestError`, as auth and app
  requests do.

## The payload

The payload is a CBOR map (RFC 8949), read with the small decoder of
this package (`decodeCbor`): definite length integers, byte and text
strings, arrays and maps, `false`, `true` and `null`. Indefinite
lengths, tags, floats, other simple values, duplicate map keys, map
keys which are neither text nor integers, and trailing bytes are
refused. Text keeps a leading byte order mark. Keys of the map this
version does not know are ignored, which is what lets a field be
added later without a new version.

The decoders and checks here are the Rust crate's, to the error
message: the server and the browser give the same verdict on the
same key, and the branding form refuses what the server refuses
(base64 with non zero trailing bits, whitespace as Rust's `str::trim`
has it). Both run the vectors of `../test_vectors.json`.

## Rendering

Without a valid key the topbar shows a "Become a supporter" button
with a heart icon, linking to `SUPPORTER_URL`
(`https://mogh.tech/supporter`). With one:

- `individual`: the name next to the heart icon.
- `organization` and `sponsor`: the name and the organization's own
  icon, replacing the heart, at the size its branding sets. The icon
  is not in the key: it comes from the branding, and the heart stays
  while none is set. With `hide_name` the icon shows alone, for an
  icon which includes the name. With `replace_home` the icon and the
  name are the app's home button instead, still leading to `/`, and
  there is no badge next to it.

Don't call the key a licence, say it unlocks anything, or say it
expires: it covers every release published up to `c`, and on those
it works forever.

## Development

```sh
npm install
npm test        # tsc, then the unit tests (node --test)
```

The tests use the fixture the platform's minting code produced with a
test root key (`tests/fixture.ts`, the same as
`mogh_supporter::fixture` in Rust). Never embed that root in a
release: `checkRootKeys` refuses it. `tests/vectors.test.ts` runs the
vectors of `../test_vectors.json`, which the Rust crate's tests run
too: add a case there, not to one side. `tests/post_quantum.test.ts`
uses the key with a post-quantum signature of the same fixture
(`hybrid_fixture` in the vectors), and issues keys of its own under
the test root, which is how the `issued_keys` vector the Rust crate
verifies was made.
