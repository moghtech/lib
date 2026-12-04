// Shared test helpers. Run the tests with `npm test`.

/** An in-memory `Storage`, shared by the stores of one "browser". */
export class MemoryStorage {
  items = new Map();
  getItem(key) {
    return this.items.has(key) ? this.items.get(key) : null;
  }
  setItem(key, value) {
    this.items.set(key, String(value));
  }
  removeItem(key) {
    this.items.delete(key);
  }
  clear() {
    this.items.clear();
  }
}

/** Replace the `localStorage` global (a getter in node 25+). */
export function setLocalStorage(descriptor) {
  Object.defineProperty(globalThis, "localStorage", {
    configurable: true,
    ...descriptor,
  });
}

/** An unsigned JWT for `sub`, enough for `extractUserIdFromJwt`. */
export function jwtFor(sub) {
  const payload = Buffer.from(JSON.stringify({ sub })).toString("base64url");
  return `e30.${payload}.sig`;
}

/** The `storage` event the browser fires in the other tabs. */
export function storageEvent(key) {
  return Object.assign(new Event("storage"), { key });
}

/**
 * Makes `crypto.subtle` of this process refuse ML-DSA-65 with
 * `refusal()`, as a runtime without it does: an unknown algorithm is a
 * `NotSupportedError` (node, Chromium), an unknown key format
 * (`raw-seed`) a `TypeError`. Change what it throws with the returned
 * setter. Each test file runs in a process of its own: the client finds
 * out once whether the runtime has ML-DSA-65.
 */
export function refuseMlDsa(refusal) {
  const subtle = globalThis.crypto.subtle;
  const importKey = subtle.importKey.bind(subtle);
  let current = refusal;
  subtle.importKey = async (format, keyData, algorithm, ...rest) => {
    const name = typeof algorithm === "string" ? algorithm : algorithm?.name;
    if (format === "raw-seed" || /^ML-DSA/i.test(name ?? "")) throw current();
    return await importKey(format, keyData, algorithm, ...rest);
  };
  return (next) => {
    current = next;
  };
}

/** What a runtime without ML-DSA-65 throws for the algorithm. */
export const NOT_SUPPORTED = () =>
  new DOMException("Unrecognized algorithm name", "NotSupportedError");
