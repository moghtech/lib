-- mogh_auth 12.0: a signing key can be enrolled with the ML-DSA-65
-- key which goes with its Ed25519 key, by the fingerprint of that
-- key (AuthImpl::create_signing_key / pin_signing_key_post_quantum).
-- An enrolled key has to sign its requests with both. NULL for a key
-- which is not enrolled, and for api keys.
ALTER TABLE api_keys ADD COLUMN post_quantum TEXT;
