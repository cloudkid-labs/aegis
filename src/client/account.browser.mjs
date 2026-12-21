// After yarn build: PLAYWRIGHT_PATH=/absolute/path/to/playwright node --test src/client/account.browser.mjs
import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import { createRequire } from "node:module";
import { resolve } from "node:path";

const { chromium } = createRequire(import.meta.url)(process.env.PLAYWRIGHT_PATH || "playwright");
const origin = "http://127.0.0.1:8080";
const email = "preview-only@example.invalid";
let browser;
before(async () => {
  browser = await chromium.launch({ executablePath: process.env.CHROME_BIN });
});
after(() => browser.close());

async function fixture(t, width = 1280) {
  const page = await browser.newPage({ viewport: { width, height: 800 }, serviceWorkers: "block" });
  const state = { authenticated: true, page, checks: 0 };
  const errors = [];
  page.on("pageerror", error => errors.push(error.name));
  t.after(async () => {
    await page.close();
    assert.deepEqual(errors, []);
  });
  page.setDefaultTimeout(3000);
  await page.route("**/*", route => {
    const req = route.request();
    const url = new URL(req.url());
    if (url.origin !== origin || req.method() !== "GET") return route.abort();
    const path = url.pathname;
    if (path === "/auth/me") {
      state.checks++;
      return route.fulfill({ json: state.authenticated ? { authenticated: true, email } : { authenticated: false } });
    }
    if (path.startsWith("/api/")) return route.fulfill({ json: { scans: [] } });
    if (path === "/" || /^\/_astro\/[\w.-]+\.(js|css)$/.test(path) || path === "/favicon.svg") {
      return route.fulfill({ path: resolve("dist", path === "/" ? "index.html" : path.slice(1)),
        headers: { "Content-Security-Policy": "default-src 'self'" } });
    }
    return route.abort();
  });
  return state;
}

async function masked(page) {
  assert.equal((await page.content()).includes(email), false, "email leaked into markup");
  assert.equal(await page.evaluate(() => JSON.stringify([localStorage, sessionStorage]).includes("@")), false);
}

test("email requires explicit disclosure and masks on leave", async t => {
  const { page } = await fixture(t);
  await page.goto(origin);
  await page.locator("#signout-link").waitFor();
  await masked(page);
  const show = page.getByRole("button", { name: "Show email" });
  await show.press("Enter");
  assert.equal(await page.locator("#session-email").innerText(), email);
  await page.getByRole("button", { name: "Hide email" }).press("Space");
  await masked(page);
  await show.click();
  await page.evaluate(() => window.dispatchEvent(new Event("blur")));
  await masked(page);
});
