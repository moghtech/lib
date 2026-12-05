# Mogh PKI

Public key identification: Ed25519 signatures, and
[Noise](https://noiseprotocol.org) handshakes over X25519 keys. With
the `hybrid` feature both come with an ML-DSA-65 key, so that a
quantum computer which finds a private key from its public key still
can't authenticate as its holder (see
[Post-quantum keys](#post-quantum-keys)).

```rust
fn main() -> anyhow::Result<()> {
  let mogh_pki::EncodedKeyPair { private, public } =
    mogh_pki::EncodedKeyPair::generate(mogh_pki::PkiKind::Signature)?;
  // The private key is secret: it has no `Display` and its `Debug`
  // is redacted. Take its text explicitly with `as_str`.
  println!("Private: {} | Public: {public}", private.as_str());

  // Whoever has the public key verifies what the private key signed.
  let signature = mogh_pki::signature::sign(&private, b"message")?;
  mogh_pki::signature::verify(&public, b"message", &signature)?;
  Ok(())
}
```

## Kinds

- `PkiKind::Signature` (Ed25519): the client signs a message both
  sides know (the request), and whoever has its public key verifies
  the signature (`signature::sign`, `signature::verify`). The verifier
  needs no key of its own, and nothing it holds lets it make a
  signature for a client. A signature verifies wherever the public key
  is known, and again whenever it is replayed: sign who the message is
  for, and a timestamp or nonce the verifier enforces a window on.
  Signing is deterministic, so only a nonce makes two signatures of
  the same message differ. Each signature has one accepted form
  (strict verification, a canonical `S`, canonical base64). With the
  `hybrid` feature, `signature::hybrid` adds an ML-DSA-65 signature by
  the key derived from the Ed25519 key.
- `PkiKind::Mutual` (Noise XX over X25519): three messages, after
  which each side knows the other's public key. With the `hybrid`
  feature, `mutual::HybridNoiseHandshake` mixes an ML-KEM-768 exchange
  into the keys of the handshake, has each side prove the ML-DSA-65
  key its X25519 key carries (two more messages), and ends in a
  session encrypted with the keys of the handshake (see
  [Mutual handshake](#mutual-handshake)).

The kind decides the algorithm of the keys (`PkiKind::key_algorithm`),
and a key of one kind is not a key of the other: it is refused with
`WrongKeyAlgorithm`, which an error can be downcast to
(`error.downcast_ref::<WrongKeyAlgorithm>()`) to tell such a key from
a malformed one.

## Keys

- A private key is stored as base64 pkcs8 der. It is parsed from pem
  (openssl), from base64 pkcs8 der (v1 or v2), or from raw key bytes:
  input of 32 characters or fewer is used as the key itself (the
  X25519 key, or the Ed25519 seed), with no key derivation, so a short
  value can be brute forced from the public key. Prefer generated
  keys. Raw bytes name no algorithm, so the same input is a different
  key for each kind. A key file holds one of these as text (pem,
  base64 pkcs8 der, or a raw key of up to 32 characters, and public
  key files pem or base64 spki der): a binary DER file (`openssl ...
  -outform DER`) is refused with an error saying so, convert it with
  `openssl pkey -inform DER` (`-pubin` for a public key). A raw key
  of exactly 32 bytes may be followed by one line break (`echo`
  writes one), which is not part of the key then; any other raw key
  is used as written.
- A private key given inline, as a person writes it down (the key of a
  node's own identity in `from_private_key_spec`, a key somebody
  chose: `Pkcs8PrivateKey::from_inline_key`,
  `EncodedKeyPair::from_inline_key`), must be pkcs8 encoded (pem, or
  base64 der) or exactly 32 raw bytes. A shorter raw value (`changeme`,
  the name of the node) is a key anybody can find from the public key,
  which is no secret, and is refused, as is a value which reads like a
  path. The errors name the accepted forms, never the value.
  `from_maybe_raw_bytes` / `EncodedKeyPair::from_private_key` still take
  shorter raw values, for keys handed out as raw values on purpose
  (onboarding and recovery keys: random, 32 characters).
- An X25519 private key can carry the seed of an ML-DSA-65 key (see
  [Post-quantum keys](#post-quantum-keys)): 132 characters of base64
  pkcs8 der instead of 64, in every form a key has (pem, base64 der,
  a key file). It is read and kept without the `hybrid` feature too
  (`Pkcs8PrivateKey::carries_post_quantum_key`). Public keys and
  public key files are the same either way.
  The seed is an attribute of the pkcs8, read in the one encoding it
  is written in. An X25519 key whose pkcs8 carries attributes in any
  other (the seed in another layout, another attribute beside it, an
  empty attributes field) is an error wherever a key is loaded, never
  the X25519 key alone: that would pass for a key without an
  ML-DSA-65 key, and `add_post_quantum_key` would write a new one
  over its own. The error says how to get the X25519 key alone:
  `openssl pkey -in <file> -out <file>.plain`. A pkcs8 without
  attributes (v1, or v2 with the public key) loads as before, and so
  does an Ed25519 key, whose attributes are dropped.
- `Pkcs8PrivateKey` has no `Display` and a redacted `Debug`, so it
  can't be formatted into a log or error by accident. Take the key
  text explicitly: `as_str`, `into_inner` or `as_pem`.
- An empty private key (or an existing empty key file) is an error:
  it would be the same, publicly known key everywhere.
- A private key file is written with its public key beside it, at
  `path.with_extension("pub")`. So a private key path ending in `.pub`
  (in any case) is refused wherever a private key is written or loaded
  to be used (`from_private_key_spec`, `load_maybe_generate`,
  `generate_write_*`, `Pkcs8PrivateKey::write_pem_*`): the public key
  would overwrite the private key. Reading one (`from_file`) is fine.
- Public keys are stored as base64 spki der. Low order points and non
  canonical encodings are refused, so a key has one string. Its first
  16 characters name the algorithm: `MCowBQYDK2VwAyEA` for Ed25519,
  `MCowBQYDK2VuAyEA` for X25519.
- Signature keys are plain RFC 8410 Ed25519 keys, as
  `openssl genpkey -algorithm ed25519` generates them (and
  `openssl pkey -pubout` derives the public key).
- `RotatableKeyPair::from_private_key_spec` takes the key inline, or
  `file:/path/to/key` (generated there when the file does not exist).
  The key file is created, never written over one
  (`mogh_secret_file::write_new`): of processes starting at once on
  the same missing key file, one creates it and the others load its
  key, so none runs on a key which is no longer on disk. A symlink at
  the path to a file which does not exist is an error, nothing is
  written through it or over it. `EncodedKeyPair::load_maybe_generate`
  does the same, while `generate_write_*` replace a key file.
  Whitespace around the spec, and around the path after `file:`, is
  no part of the path (a stray space or `\r` from an environment
  variable would otherwise name another file, and have a new key
  generated there), and `file:` without a path is an error.
  `SpkiPublicKey::from_spec` reads public key specs the same way, and
  `key_spec_path` gives the path of a spec to apps which need it.
  What reads as a path without the prefix (`/path/to/key`,
  `keys/core.key`, `File:/path`, see `looks_like_a_path`) is an
  error: up to 32 bytes are a raw key, so it would be taken for the
  key itself.
  The pair keeps its kind, every key it rotates to is of the same
  algorithm. `generated()` tells whether the load generated the key
  (there was no file): a key nothing can know yet, eg. not registered
  with the server which has to accept it. Of processes racing to
  create the key file, only the one which created it.
  A rotation file beside the key file (`<path>.next`, `<path>.old`)
  holding a key of the other algorithm is refused (`WrongKeyAlgorithm`,
  with a context naming the file), before a key is generated: it was
  left by a rotation of an earlier key of the other algorithm, and no
  rotation of this key could resume or finish with it there. It is left
  as it is, for the operator to move away (after revoking its key
  wherever it is still registered).
  A file backed pair can rotate: in one step (`rotate`), or in two
  phases for a key registered elsewhere (`begin_rotation`, register
  the candidate, `commit`, revoke `retired`, `finish_rotation`).
  `begin_rotation` resumes the candidate of an interrupted rotation
  (`<path>.next`), which may be registered already;
  `candidate_waiting()` tells beforehand whether it will, by the same
  rule (a key of the pair's kind other than the live one). A
  `<path>.next` which holds no key is replaced by a new candidate; one
  which holds an X25519 key with attributes this version doesn't read
  is a key somebody may have registered, so `begin_rotation` fails on
  it and leaves it as it is. A rotation file holds the live key when
  its key has the live public key: an X25519 key is the same key with
  and without its ML-DSA-65 key. One rotation of a pair at a time, and
  only one process may rotate a given key file. `rotate` and `commit`
  write the key file with `mogh_secret_file`: an atomic replace
  keeping its owner, group and mode, or an in place write (not
  atomic) where the file can't be replaced, like a docker /
  kubernetes single file mount. A commit whose write fails
  midway leaves the key in use only at `<path>.old`, which
  `begin_rotation` and `finish_rotation` then keep, until the live
  file holds that key again or a retried commit switches.
  The pair keeps the key path resolved (`path()`: absolute, every
  symlink followed), so a key path which is a symlink (eg. from the
  config directory into a persistent volume) is rotated where it
  points: the link stays, the file it points to holds the new key,
  and the rotation files and the public key file are written beside
  that file. A file it points to named `*.pub` is refused.
  A key file under `/run/secrets/` (by its resolved path), where
  Docker puts secrets, is not rotated, whatever its mode, also by
  root: `rotate` and `begin_rotation` refuse it, before anything is
  written. It may be a copy of a secret, which Docker Compose writes
  again each time it starts the container (a secret from
  `environment:`), and the copy would bring back the previous key,
  which the other side no longer accepts once the rotation is done.
  The error says the way out: rotate the secret itself (a new private
  key in it, its public key registered in place of the previous one),
  or keep the key file where it persists. A copy elsewhere is not told
  apart. `finish_rotation` still removes a retired key which an
  earlier version left there.

## Post-quantum keys

A quantum computer finds an Ed25519 or X25519 private key from its
public key. With the `hybrid` feature (which brings aws-lc-rs) every
key comes with an ML-DSA-65 key (FIPS 204), and its holder proves
both: whoever broke one of the two algorithms still fails the other.

- A signature key derives its ML-DSA-65 key from the Ed25519 seed
  (`pq::seed_of_signature_key`):
  `HKDF-SHA256(key: the seed, salt: none, info: "mogh_pki ML-DSA-65
  seed v1", length: 32)` is the seed of the ML-DSA-65 key. Nothing is
  added to the key or its file, and every implementation makes the
  same key from it (WebCrypto, Go and openssl have both steps).
- A mutual key carries a random ML-DSA-65 seed beside the X25519 key,
  as an attribute in the same pkcs8: an X25519 private key can be
  found from its public key, so nothing can be derived from it.
  `EncodedKeyPair::generate` makes such keys, and so does every
  rotation. `RotatableKeyPair::add_post_quantum_key` gives one to the
  key file of a key from before 4.2: the X25519 key and its public key
  stay the same. A key file which may be a copy of a secret is left as
  it is, with an error, also by root: one under `/run/secrets/`, where
  Docker puts secrets, whatever its mode, and elsewhere one without
  write permission for anyone (`0400`, `0444`). Docker Compose copies
  a secret from `environment:` into the container each time it starts
  it (to `/run/secrets/<name>` unless its `target` is another absolute
  path, with the `mode` of the compose file, `0444` without one), so
  each copy would get another ML-DSA-65 key, which whoever pinned the
  one before refuses. A copy elsewhere which has write permission (such
  a secret with a `target` and a writable `mode`, or a tool which
  writes the key file again) is not told apart: give whatever makes it
  the key file as it is once it has its ML-DSA-65 key.
  Processes which share the key file end up on one ML-DSA-65 key, also
  when they start together: the key file is read and written under an
  exclusive lock on it (`flock`), and whoever comes second takes the
  key the first one wrote. Without the lock (on other platforms than
  unix, and on a filesystem which doesn't lock) two processes which
  add the key at the same moment can each write one, of which the file
  keeps the last. The key file is written like in a rotation: replaced
  by a new file, or in place where it can't be replaced (a single file
  mount), which a power loss during the write can damage, and here
  there is no second copy of the key on disk.
  `openssl pkey` reads such a file as the X25519 key it is, and
  `openssl pkey -in key -out key.plain` writes the X25519 key alone to
  a new file. Never write to the key file itself: some versions of
  openssl (3.0.2, for one) empty it before they read it, and the key
  is lost. `cp key.plain key` then puts the new one in place with the
  owner and mode of the key file (`mv` would leave the key file to
  whoever ran openssl, `0600`). An older mogh_pki doesn't know the
  ML-DSA-65 key: 4.1 reads the key file as the X25519 key alone,
  without a word of what it left out, and mogh_pki 1 (Komodo v2.3)
  refuses it (`Private key must be 32 characters or less, or pkcs8
  encoded`).
- `pq::HybridPublicKey` is what the other side keeps: the public key
  as before, alone or followed by `.` and the fingerprint of the
  ML-DSA-65 public key (the base64 SHA-256 of its spki der), 105
  characters: `MCow...=.LGZT...=`. The ML-DSA-65 public key itself
  (1952 bytes) comes with every proof.
  `EncodedKeyPair::hybrid_public_key` gives the form for a pair.
- `HybridPublicKey::check` compares the key somebody proved with a
  pinned one. A pin with a fingerprint requires the ML-DSA-65 key:
  without it the verdict is `PinVerdict::PostQuantumRequired`, refuse.
  A pin without one accepts the classical key, and tells when its
  holder proved an ML-DSA-65 key too (`PinVerdict::MatchUnpinned`):
  store the key which was proved in its place, and the pin requires
  both from then on. No quantum computer breaks the classical proof
  today, so the ML-DSA-65 key which comes with it is the holder's.
  Going back (a holder which runs an older version again) takes
  replacing the pin by the classical key on purpose.
- `signature::hybrid::{sign, verify}` (or a `HybridSigner`, to sign
  more than once): the Ed25519 signature followed by the ML-DSA-65
  signature, 3373 bytes, 4500 characters in base64. Both are over the
  message as given: start it with a line which names the hybrid
  scheme and both keys. The ML-DSA-65 half is randomized, and whoever
  broke one algorithm can replace that half of a signature they saw:
  tell a replay by a nonce in the message, not by the signature.
- `mutual::HybridNoiseHandshake` has each side sign the handshake with
  its ML-DSA-65 key, see [Mutual handshake](#mutual-handshake).

To check another implementation: the Ed25519 key of RFC 8410 (seed
`d4ee72dbf913584ad5b6d8f1f769f8ad3afe7c28cbf1d4fbe097a88f44755842`)
has the ML-DSA-65 seed
`854d84c23e86835835d43acd2bdfc6311815611769475f59266c8933e9ff993c`
and the fingerprint `LGZTg0UHCkNViPgfYef7dxuKnwTCAN2hye+H65uG+LM=`.

## Mutual handshake

With the `hybrid` feature, `mutual::HybridNoiseHandshake` is the
handshake of `PkiKind::Mutual` keys: each side proves it holds its
private keys to the other, and the two end up with a session only
they can read and write.

```rust,ignore
use mogh_pki::mutual::HybridNoiseHandshake;

// The same on both sides: what identifies the connection.
let prologue = b"komodo.example.com|server=web-1";
let mut client =
  HybridNoiseHandshake::new_initiator(client_private_key, prologue)?;
let mut server =
  HybridNoiseHandshake::new_responder(server_private_key, prologue)?;

// Three Noise messages, each sent to the other side.
server.read_message(&client.next_message()?)?;
client.read_message(&server.next_message()?)?;
// The client knows the server's X25519 key now: enough to stop
// talking to a server nobody knows.
let server_public_key = client.remote_public_key()?;
server.read_message(&client.next_message()?)?;

// Two proofs: each side signs the handshake with its ML-DSA-65 key.
client.read_message(&server.next_message()?)?;
// Who the server is: compare it with the pinned key before going on.
let server_key = client.remote_hybrid_public_key()?;
assert!(pinned_server_key.check(&server_key).accepted());
server.read_message(&client.next_message()?)?;
// And who the client is.
let client_key = server.remote_hybrid_public_key()?;
assert!(pinned_client_key.check(&client_key).accepted());

// Everything after that goes through the session.
let (mut client, mut server) =
  (client.into_session()?, server.into_session()?);
let sealed = client.seal(b"hello")?;
assert_eq!(server.open(&sealed)?, b"hello");
```

- It is `Noise_XXpsk3_25519_ChaChaPoly_BLAKE2s`, followed by two
  proofs. The first message carries a new ML-KEM-768 key (FIPS 203) as
  its payload, the second the ciphertext made for it, and the ML-KEM
  secret is the pre shared key mixed in with the third. Then each
  side, the responder first, sends its ML-DSA-65 public key with its
  signature over its role and the handshake hash (which covers the
  prologue, both X25519 keys and every message before), sealed with
  the keys of the handshake. A side whose key carries no ML-DSA-65 key
  says so instead. The messages are 1232, 1184 and 64 bytes, and 5300
  for each proof (17 without a key).
- The session keys depend on the X25519 exchanges and on the ML-KEM
  secret: a session recorded today stays unreadable unless both are
  broken, so also to a quantum computer built later.
- Who the other side is tells `remote_hybrid_public_key`, once its
  proof was read: its X25519 key, with the fingerprint of the
  ML-DSA-65 key when it proved one. Compare it with the pinned key
  (`pq::HybridPublicKey::check`, see
  [Post-quantum keys](#post-quantum-keys)). Whoever computed the
  X25519 private key from its public key passes a pin of that key
  alone, and fails a pin with a fingerprint.
- The session (`NoiseSession`, or its two directions after `split`)
  seals a message of any length into one piece, `sealed_len` bytes
  long (16 more for every 65519 bytes started). Carry each piece whole
  and in order, eg. as a websocket message. An opener takes only the
  next message the other side sealed, whole and unchanged: one which
  was changed, cut, joined with another, repeated, left out or moved
  is an error, and so is every message after it. End the connection
  then.
- A session exists once the fifth message is through, and says nothing
  about who the other side is beyond the key it proved. Check the key
  before trusting what arrives, and before sending what only its
  holder may read. The initiator can check before it sends its own
  proof.
- Both sides give the same prologue. A responder given another one
  fails on the first message (a client which connected to another host
  than the server takes itself for).
- `mutual::MutualNoiseHandshake`, the handshake before 4.2, is
  deprecated: it ends once both sides know the other's key, and
  nothing sent afterwards is bound to it. Whoever sits between the two
  sides can pass the three messages on, and then read and change what
  follows, unless the connection underneath is authenticated by other
  means (TLS with a verified certificate). The two handshakes don't
  speak to each other: a hybrid responder refuses the first message of
  the old one with `mutual::LegacyHandshake`
  (`error.downcast_ref::<LegacyHandshake>()`), and the old responder
  can't read the first message of the hybrid one.
- An app which still logs in with sides on the old handshake must
  keep two sides on the hybrid one from being made to fall back by
  whoever sits between them. The responder says which handshake it
  does in something both handshakes bind (the prologue: a mark in a
  nonce it sends first, say), and the initiator does the old one only
  without that. Each side then binds what it saw, so an old handshake
  between two sides on the hybrid one fails. And neither side does the
  old handshake on a connection the hybrid one finished on before: the
  session of the first would stay, with whoever did that one.

## CLI

With the `cli` feature, `mogh_pki::cli::KeyCommand` is a clap subcommand an app
nests under its own (eg. `km key`, `periphery key`), handled by
`mogh_pki::cli::handle(&command, kind)`:

- `key generate` (`gen`, `g`) prints a new key pair, written to no file.
  With the `hybrid` feature the public key is printed as it is pinned,
  here and by `key compute`: followed by `.` and the fingerprint of the
  ML-DSA-65 key of the private key (`pq::HybridPublicKey`), where it has one.
- `key compute` (`comp`, `c`) prints the public key of a private key, read from
  `-` (stdin, the default: typed then Ctrl-D, or piped in) or
  `file:/path/to/key` (a key file, as a `file:` private key spec). The key
  itself is refused as the argument, with an error which doesn't repeat it:
  every local user can read a process's arguments (`ps`), and the shell keeps
  them in its history. Read from stdin, the key itself is taken.

`--format` (`-f`) prints `standard`, `json` or `json-pretty`. The private key
given to `key compute` is never printed back.

## Since 3.0

`PkiKind::OneWay` (one message of a Noise IK handshake over X25519
keys) is replaced by `PkiKind::Signature`. The one way message was
validated with the server's private key, which could therefore also
make one for any client key. A signature is verified with the client's
public key alone.

- Signature keys are Ed25519 keys: the X25519 keys used for
  `PkiKind::OneWay` are refused (`WrongKeyAlgorithm`), generate new
  ones. The keys of `PkiKind::Mutual` are unchanged.
- `one_way::OneWayNoiseHandshake` is gone, use `signature::sign` and
  `signature::verify`. Neither side needs the other's key to sign, so
  what the one way message was bound to implicitly (the server it was
  made for) has to be part of the signed message.
- Whatever parses or derives a key takes the `PkiKind` it is used as:
  `Pkcs8PrivateKey::{from_file, from_maybe_raw_bytes, from_raw_bytes,
  maybe_raw_bytes, raw_bytes, as_raw_bytes}` and
  `SpkiPublicKey::{from_spec, from_file, from_maybe_pem, from_der,
  from_raw_bytes, maybe_pem_to_raw_bytes, der_to_raw_bytes}`.
- `compute_public_key_using_dh` / `from_private_key_using_dh` are
  `Pkcs8PrivateKey::compute_public_key` /
  `SpkiPublicKey::from_private_key`.
- `RotatableKeyPair` keeps its kind (`kind()`): `rotate`,
  `begin_rotation` and `retired` take none.
- `PkiKind::noise_params` is gone.

## Since 4.0

Added `key_spec_path` (the `file:` rule, for apps which need the path
of a spec), `RotatableKeyPair::generated` and
`Pkcs8PrivateKey::from_inline_key` / `EncodedKeyPair::from_inline_key`.
What a deployment can run into on upgrade:

- A private key given inline (not `file:`) must be pkcs8 encoded (pem,
  or base64 der) or exactly 32 raw bytes: a shorter raw key, which
  used to be zero padded into the key, stops the start. A short raw key
  must be regenerated (`key generate`, then register its public key
  where the old one was) or given as pkcs8: the pkcs8 form of the same
  key is `EncodedKeyPair::from_private_key(kind, key).private`, but it
  stays as guessable as it was, so regenerate when you can. Key files
  are read in any form, as before.
- `file:` specs (private and public) are read without the whitespace
  around them, also after `file:`, and `file:` without a path is an
  error. A stray space used to name another file, where a new private
  key was generated.
- A private key path ending in `.pub` is an error, also for an
  existing key file: rename it (eg. to `.key`) and change the spec.
- A `<key>.next` / `<key>.old` holding a key of the other algorithm
  stops the load of the key pair: move it away.
- `SpkiPublicKey::from_file` (and so `from_spec`) names the file when
  it holds no valid key.
- A missing key file is created, never written over: processes
  starting at once on the same missing key file all run on the key
  on disk, and only one of them reports `generated()`. A symlink at
  the key path to a file which does not exist is an error: it used to
  be replaced by a new key file.
- A `file:` key path which is a symlink is rotated where it points
  (the link used to be replaced by a file holding the new key, while
  the file it pointed to kept the previous one). `<key>.next`,
  `<key>.old` and the `.pub` file are written beside the file the
  link points to, not beside the link, and `RotatableKeyPair::path`
  is that file. Rotation files an earlier version left beside a link
  (a two phase rotation in flight during the upgrade) stop the load:
  move them where the error says, beside the file the link points
  to.

## Since 4.2

Added the `hybrid` feature (aws-lc-rs), see
[Post-quantum keys](#post-quantum-keys) and
[Mutual handshake](#mutual-handshake):

- `pq`: `PqSigningKey`, `PqPublicKey`, `PqFingerprint`,
  `HybridPublicKey`, `PinVerdict`, `seed_of_signature_key`.
- `signature::hybrid`: `sign`, `verify`, `well_formed`,
  `HybridSigner`.
- `mutual::HybridNoiseHandshake`, the session it ends in
  (`mutual::NoiseSession`, `SessionSealer`, `SessionOpener`,
  `sealed_len`) and `mutual::LegacyHandshake`.
- `EncodedKeyPair::hybrid_public_key`,
  `Pkcs8PrivateKey::{post_quantum_key, with_post_quantum_key}` and
  `RotatableKeyPair::add_post_quantum_key`.

With the feature, a new X25519 key carries an ML-DSA-65 key
(`EncodedKeyPair::generate`, a rotation, a key file created because
there was none): 132 characters instead of 64. mogh_pki 4.1 reads
such a key as the X25519 key alone, mogh_pki 1 (Komodo v2.3) refuses
it. Existing keys stay as they are until `add_post_quantum_key` is
called for them. The CLI prints public keys with the fingerprint of
the ML-DSA-65 key.

Without the feature: `mutual::MutualNoiseHandshake` is deprecated, an
X25519 private key which carries an ML-DSA-65 seed is read and kept
with it (`Pkcs8PrivateKey::carries_post_quantum_key`), and
`SpkiPublicKey` is `Eq` and `Hash`. Public keys, and the private keys
there are, are unchanged. An X25519 private key whose pkcs8 carries
any other attributes (which were dropped before) is refused, see
[Keys](#keys).
