import { readFileSync } from "fs";
import path from "path";
import { defineConfig } from "@playwright/test";

/**
 * UI tests against the real thing: the example server serves the built
 * ui (`npm run build` first) on one origin, with the mock identity
 * provider next to it. Both are started (and built) by playwright.
 */

const REPO = path.resolve(import.meta.dirname, "../..");
const DATA = path.resolve(import.meta.dirname, ".e2e");

export const APP_PORT = 9230;
export const IDP_PORT = 9231;
// `localhost` is a secure context, which passkeys need.
export const APP_URL = `http://localhost:${APP_PORT}`;
export const IDP_URL = `http://127.0.0.1:${IDP_PORT}`;

/**
 * The supporter key of mogh_supporter's fixture which has a
 * post-quantum signature (for `komodo`, which the example plays),
 * wrapped like a pasted key would be: about 4.7 KB of text, read from
 * the vectors the Rust crate and the typescript package share. An
 * admin sets it in the settings in e2e/supporter.spec.ts, with the
 * branding of the organization, and the badge shows "Acme Corp" for
 * it.
 */
export const SUPPORTER_KEY: string = (
  JSON.parse(
    readFileSync(path.join(REPO, "supporter/test_vectors.json"), "utf8"),
  ).hybrid_fixture[0].key as string
)
  .match(/.{1,68}/g)!
  .join("\n");

/**
 * The fixture's key for the same supporter without a post-quantum
 * signature: signed by the test root with Ed25519 alone. The example
 * gives its root key with the ML-DSA-65 key, so this one is refused,
 * by the server and by the browser.
 */
export const CLASSICAL_SUPPORTER_KEY = [
  "qGF2AWFrSP6BLBLzq0zmYWlQAZCjwntqfMKx8EpdnjyPIWFhZmtvbW9kb2FuaUFjbWUg",
  "Q29ycGF0bG9yZ2FuaXphdGlvbmFzajIwMjUtMDEtMTVhY2oyMDI3LTA5LTMw.B569urTv",
  "MsFeTldR8Cmt9cnCY7SB81t_cG4-53VueFqF51BOmrAmoYk1o0toBHlUe0Z0WBpN2sGD",
  "Eri4TVCwCA.NUVlvQ9tLCimq2RpjTvrr9t44m-zUjHDDVk5nymZQQw",
].join("\n");

export default defineConfig({
  testDir: "./e2e",
  globalSetup: "./e2e/global-setup.ts",
  // The tests share one server (and its rate limiter, sessions, ...).
  workers: 1,
  fullyParallel: false,
  timeout: 60_000,
  expect: { timeout: 10_000 },
  reporter: [["list"]],
  use: {
    baseURL: APP_URL,
    trace: "retain-on-failure",
    screenshot: "only-on-failure",
  },
  projects: [{ name: "chromium", use: { browserName: "chromium" } }],
  webServer: [
    {
      command: `cargo run -q -p example_mock_idp -- ${IDP_PORT}`,
      cwd: REPO,
      url: `${IDP_URL}/.well-known/openid-configuration`,
      timeout: 600_000,
      reuseExistingServer: false,
    },
    {
      // A fresh database for every run.
      command: `rm -rf ${JSON.stringify(DATA)} && cargo run -q -p example_server`,
      cwd: REPO,
      url: `${APP_URL}/version`,
      timeout: 600_000,
      reuseExistingServer: false,
      env: {
        EXAMPLE_TITLE: "Example E2E",
        EXAMPLE_HOST: APP_URL,
        EXAMPLE_PORT: String(APP_PORT),
        EXAMPLE_BIND_IP: "127.0.0.1",
        EXAMPLE_DATABASE_PATH: path.join(DATA, "example.db"),
        // 32 bytes at least, or the server refuses to start.
        EXAMPLE_JWT_SECRET: "e2e-jwt-secret-of-the-playwright-suite",
        EXAMPLE_UI_PATH: path.resolve(import.meta.dirname, "dist"),
        EXAMPLE_BCRYPT_COST: "4",
        // The tests fail logins on purpose, all from one ip.
        EXAMPLE_AUTH_RATE_LIMIT_MAX_ATTEMPTS: "1000",
        // And start every external login from it.
        EXAMPLE_AUTH_LOGIN_START_LIMIT: "1000",
        // Short, so a test can wait for a login to stop being recent.
        // Every test logs in at its start and is done long before.
        EXAMPLE_REAUTHENTICATION_WINDOW_SECONDS: "15",
        EXAMPLE_OIDC_ENABLED: "true",
        EXAMPLE_OIDC_PROVIDER: IDP_URL,
        EXAMPLE_OIDC_CLIENT_ID: "example-client-id",
        EXAMPLE_OIDC_CLIENT_SECRET: "example-client-secret",
        EXAMPLE_LOGGING_LEVEL: "debug",
      },
    },
  ],
});
