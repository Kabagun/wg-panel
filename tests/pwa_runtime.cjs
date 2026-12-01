const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");

const ORIGIN = "https://vpn.example.test";
const STATIC = path.join(__dirname, "..", "src", "wg_panel", "static");
const absolute = (url) => new URL(url, ORIGIN).href;

function runScript(filename, context) {
  vm.runInNewContext(fs.readFileSync(path.join(STATIC, filename), "utf8"), context, { filename });
}

function startWorker({ poison = false } = {}) {
  const events = new Map();
  const cacheData = new Map([
    ["wg-panel-pwa-v0", new Map()],
    ["wg-panel-pwa-v1", new Map([[absolute("/pwa/offline"), "previous app name"]])],
    ["wg-panel-pwa-v2", new Map([[absolute("/static/pwa.css"), "previous install controls"]])],
    ["wg-panel-pwa-v3", new Map([[absolute("/static/pwa.css"), "previous install help"]])],
    ["wg-panel-pwa-v4", new Map([[absolute("/static/pwa.css"), "previous guide styles"]])],
    ["wg-panel-pwa-v5", new Map([[absolute("/static/pwa.css"), "previous phone illustrations"]])],
    ["wg-panel-pwa-v6", new Map([[absolute("/static/pwa.css"), "old install banner"]])],
    ["wg-panel-pwa-v7", new Map([[absolute("/pwa/offline"), "previous light offline page"]])],
    ["wg-panel-pwa-v8", new Map([[absolute("/pwa/offline"), "previous dark offline page"]])],
    ["other-app-cache", new Map([[absolute("/dashboard"), "unrelated private dashboard"]])],
  ]);
  const downloads = [];
  const state = { online: true, status: 200, claimed: false };
  runScript("service-worker.js", {
    self: {
      location: { origin: ORIGIN },
      addEventListener: (name, callback) => events.set(name, callback),
      clients: { claim: async () => { state.claimed = true; } },
    },
    caches: {
      keys: async () => [...cacheData.keys()],
      delete: async (name) => cacheData.delete(name),
      open: async (name) => {
        if (!cacheData.has(name)) cacheData.set(name, new Map());
        return { put: async (key, response) => cacheData.get(name).set(key, response) };
      },
      match: async (key, options) => cacheData.get(options.cacheName)?.get(key),
    },
    URL,
    fetch: async (input, options) => {
      if (!state.online) throw new TypeError("simulated connection failure");
      if (typeof input !== "string") return { status: state.status, url: input.url, online: true };
      downloads.push({ url: input, options });
      const mime = input.endsWith(".svg") ? "image/svg+xml"
        : (input.endsWith(".css") ? "text/css" : "text/html; charset=utf-8");
      const headers = new Headers({ "Content-Type": mime, "Content-Disposition": "inline; filename=public-asset" });
      if (poison && input.endsWith(".css")) headers.set("Content-Disposition", "attachment");
      return { type: "basic", status: 200, url: input, headers };
    },
  });

  function waitFor(name) {
    let result;
    events.get(name)({ waitUntil: (promise) => { result = promise; } });
    return result;
  }

  function request(url, { mode = "navigate", method = "GET", headers = {} } = {}) {
    let result;
    events.get("fetch")({
      request: { url: absolute(url), mode, method, headers: new Headers(headers) },
      respondWith: (response) => { result = response; },
    });
    return result;
  }

  return { cacheData, downloads, state, waitFor, request };
}

async function testWorker() {
  const worker = startWorker();
  await worker.waitFor("install");
  assert.equal(worker.downloads.length, 4);
  const cache = worker.cacheData.get("wg-panel-pwa-v9");
  assert.deepEqual([...cache.keys()].sort(), [
    absolute("/pwa/offline"), absolute("/static/cabinet-admin-auth.css"),
    absolute("/static/favicon.svg"), absolute("/static/pwa.css"),
  ]);
  for (const download of worker.downloads) {
    assert.equal(download.options.credentials, "omit");
    assert.equal(download.options.redirect, "error");
  }

  const poisoned = startWorker({ poison: true });
  await assert.rejects(poisoned.waitFor("install"), /Unexpected public offline asset response/);
  assert.equal(poisoned.cacheData.has("wg-panel-pwa-v9"), false);
  assert.equal(poisoned.cacheData.get("wg-panel-pwa-v8").get(absolute("/pwa/offline")), "previous dark offline page");
  assert.equal(poisoned.cacheData.get("wg-panel-pwa-v7").get(absolute("/pwa/offline")), "previous light offline page");
  assert.equal(poisoned.cacheData.get("wg-panel-pwa-v5").get(absolute("/static/pwa.css")), "previous phone illustrations");
  assert.equal(poisoned.cacheData.get("wg-panel-pwa-v4").get(absolute("/static/pwa.css")), "previous guide styles");

  await worker.waitFor("activate");
  assert.deepEqual([...worker.cacheData.keys()], ["other-app-cache", "wg-panel-pwa-v9"]);
  assert.equal(worker.state.claimed, true);

  for (const status of [200, 302, 401, 403, 503]) {
    worker.state.status = status;
    for (const page of ["/dashboard", "/pwa/install?platform=ios"]) {
      const result = await worker.request(page);
      assert.equal(result.status, status);
      assert.equal(result.online, true);
    }
  }
  worker.state.online = false;
  for (const url of ["/dashboard", "/login", "/device/test-phone/happ?mode=custom", "/pwa/install?platform=ios"]) {
    assert.equal((await worker.request(url)).url, absolute("/pwa/offline"));
  }
  for (const url of [
    "/device/test-phone/download", "/device/test-phone/happ/bundle/download",
    "/device/test-phone/happ/access/token", "/device/test-phone/happ/login/token",
    "/reset/token", "/happ/sub/test-phone/token/bundle", "/downloads/happ/windows",
    "/manifest.webmanifest", "/static/browser-setup.exe", "/static/pwa.css?dynamic=1",
    "/static/pwa-guide-ios-share.png", "/static/pwa-guide-android-menu.png",
    "https://other.example.test/dashboard",
  ]) {
    assert.equal(worker.request(url), undefined, `Sensitive or unlisted URL captured: ${url}`);
  }
  assert.equal(worker.request("/dashboard", { mode: "cors" }), undefined);
  assert.equal(worker.request("/dashboard", { method: "POST" }), undefined);
  assert.equal(worker.request("/login", { method: "HEAD" }), undefined);
  assert.equal(worker.request("/static/pwa.css", { headers: { Range: "bytes=0-9" } }), undefined);
  assert.equal((await worker.request("/static/pwa.css")).url, absolute("/static/pwa.css"));
  const offlineTheme = "/static/cabinet-admin-auth.css";
  assert.equal((await worker.request(offlineTheme, {mode: "cors"})).url, absolute(offlineTheme));
  assert.equal(worker.request(offlineTheme + "?dynamic=1", {mode: "cors"}), undefined);
  assert.equal(cache.size, 4);
}

const DISMISSAL_KEY = "wg-panel:pwa-install-dismissed-v2";
const NOW = 1780000000000;
const WEEK = 7 * 24 * 60 * 60 * 1000;
const PHONE = "Mozilla/5.0 (iPhone; CPU iPhone OS 26_0 like Mac OS X)";
const ANDROID = "Mozilla/5.0 (Linux; Android 15) AppleWebKit/537.36 Chrome/141.0";

function memoryStorage() {
  const entries = new Map();
  return {
    entries,
    getItem: (key) => entries.get(key) ?? null,
    setItem: (key, value) => entries.set(key, value),
    removeItem: (key) => entries.delete(key),
  };
}

function unavailable() {
  throw new Error("Storage access blocked");
}

function startInstallControl({
  mediaStandalone = false, userAgent = "", platform = "", maxTouchPoints = 0,
  iosStandalone = false, userAgentData, account = "", tourState = "settled", time = NOW, dashboard = true,
  localStorage = memoryStorage(), sessionStorage = memoryStorage(),
} = {}) {
  const events = new Map();
  let registered;
  const document = { currentScript: { dataset: { pwaWorker: "/service-worker.js", account } },
    documentElement: { dataset: { cabinetTourState: tourState } } };

  function node(hidden = false, named = {}) {
    const handlers = new Map();
    return {
      hidden,
      focus() { document.activeElement = this; },
      contains(element) {
        return element === this || Object.values(named).some((child) => child.contains(element));
      },
      querySelector: (selector) => named[selector] ?? null,
      addEventListener: (event, handler) => handlers.set(event, handler),
      click: () => handlers.get("click")?.(),
    };
  }

  const main = node();
  const fallback = Object.assign(node(), { href: absolute("/pwa/install") });
  const button = node(true);
  const help = node(false, {
    "[data-pwa-prompt]": button,
    "[data-pwa-fallback]": fallback,
  });
  const accountPrompt = node(true);
  const accountFallback = Object.assign(node(), { href: absolute("/pwa/install") });
  const accountControl = node(false, {
    "[data-pwa-prompt]": accountPrompt,
    "[data-pwa-fallback]": accountFallback,
  });
  const mobileFallback = Object.assign(node(), { href: absolute("/pwa/install") });
  const mobileButton = node(true);
  const dismiss = node();
  const iosTip = node(true);
  const notice = node(true, {
    "[data-pwa-prompt]": mobileButton,
    "[data-pwa-fallback]": mobileFallback,
    "[data-pwa-dismiss]": dismiss,
    "[data-pwa-ios-tip]": iosTip,
  });
  document.querySelector = (selector) => dashboard && selector === "[data-pwa-notice]" ? notice : null;
  document.querySelectorAll = (selector) => selector === "[data-pwa-install]" ? [help, accountControl] : [];
  document.getElementById = (id) => id === "main" ? main : null;
  runScript("pwa.js", { document,
    URL,
    Date: { now: () => time },
    navigator: {
      userAgent, platform, maxTouchPoints, userAgentData, standalone: iosStandalone,
      serviceWorker: { register: async (url, options) => { registered = { url, options }; } },
    },
    window: {
      get localStorage() { return localStorage === false ? unavailable() : localStorage; },
      get sessionStorage() { return sessionStorage === false ? unavailable() : sessionStorage; },
      matchMedia: () => ({ matches: mediaStandalone }),
      addEventListener: (name, callback) => events.set(name, callback),
    },
  });
  return {
    registered, events, button, fallback, help, notice, mobileFallback,
    mobileButton, dismiss, iosTip, main, document, localStorage, sessionStorage,
    accountPrompt, accountFallback, accountControl,
  };
}

async function testDesktopInstallControl() {
  const pwa = startInstallControl({ userAgent: "Mobile Safari", platform: "MacIntel" });
  assert.equal(pwa.registered.url, "/service-worker.js");
  assert.equal(pwa.registered.options.scope, "/");
  assert.equal(pwa.registered.options.updateViaCache, "none");
  assert.equal(pwa.button.hidden, true);
  assert.equal(pwa.fallback.hidden, false);
  assert.equal(pwa.notice.hidden, true);
  assert.equal(pwa.fallback.href, absolute("/pwa/install"));
  assert.equal(pwa.help.hidden, true);
  assert.equal(pwa.accountControl.hidden, true);
  assert.equal(pwa.events.has("beforeinstallprompt"), false);
}

function testPlatformGuidance() {
  for (const [config, platform] of [
    [{ userAgent: `${PHONE} Version/26.0 Mobile/15E148 Safari/604.1` }, "ios"],
    [{ userAgent: `${PHONE} CriOS/141.0 Mobile/15E148 Safari/604.1` }, "ios"],
    [{ userAgent: `${PHONE} AppleWebKit/605.1.15 Mobile/15E148` }, "ios"],
    [{ userAgent: "Mozilla/5.0 (Macintosh; Intel Mac OS X) Safari/605.1.15",
      platform: "MacIntel", maxTouchPoints: 5 }, "ios"],
    [{ userAgent: "Mozilla/5.0 (Macintosh; Intel Mac OS X) Mobile/15E148 Safari/605.1.15" }, "ios"],
    [{ userAgent: ANDROID }, "android"],
    [{ userAgentData: { platform: "Android" } }, "android"],
  ]) {
    const pwa = startInstallControl(config);
    assert.equal(pwa.notice.hidden, false);
    assert.equal(pwa.iosTip.hidden, platform !== "ios");
    for (const link of [pwa.fallback, pwa.accountFallback, pwa.mobileFallback]) {
      assert.equal(link.href, absolute(`/pwa/install?platform=${platform}`));
    }
  }
  for (const config of [{ mediaStandalone: true }, { iosStandalone: true }]) {
    const pwa = startInstallControl({ userAgent: PHONE, ...config });
    assert.equal(pwa.notice.hidden, true);
    assert.equal(pwa.help.hidden, true);
    assert.equal(pwa.events.has("beforeinstallprompt"), false);
  }
  const withoutNotice = startInstallControl({ userAgent: PHONE, dashboard: false });
  assert.equal(withoutNotice.notice.hidden, true);
  assert.equal(withoutNotice.fallback.href, absolute("/pwa/install?platform=ios"));
}

function testTourThenInstall() {
  const localStorage = memoryStorage();
  for (const userAgent of [PHONE, ANDROID]) {
    const config = { userAgent, localStorage, account: "first", tourState: "pending" };
    const first = startInstallControl(config);
    assert.equal(first.notice.hidden, true);
    first.events.get("cabinet-tour-finished")();
    assert.equal(first.notice.hidden, false);
    first.events.get("cabinet-tour-started")();
    assert.equal(first.notice.hidden, true);
    first.events.get("cabinet-tour-finished")();
    first.dismiss.click();
    const later = startInstallControl({ ...config, tourState: "settled" });
    assert.equal(later.notice.hidden, true);
    assert.equal(later.accountControl.hidden, false);
    assert.equal(later.accountFallback.hidden, false);
    assert.equal(later.accountFallback.href, absolute(`/pwa/install?platform=${userAgent === PHONE ? "ios" : "android"}`));
    assert.equal(startInstallControl({ ...config, account: "second", tourState: "settled" }).notice.hidden, false);
    localStorage.removeItem("wg-panel:pwa-install-v3:first");
  }
}

function testNoticeDismissal() {
  const localStorage = memoryStorage();
  const config = { userAgent: PHONE, localStorage };
  localStorage.setItem("wg-panel:pwa-install-dismissed-at", String(NOW));
  const first = startInstallControl(config);
  assert.equal(first.notice.hidden, false);
  assert.equal(startInstallControl(config).notice.hidden, false);
  first.events.get("pageshow")({ persisted: true });
  assert.equal(first.notice.hidden, false);
  first.dismiss.focus();
  first.dismiss.click();
  assert.equal(first.notice.hidden, true);
  assert.equal(first.document.activeElement, first.main);
  assert.equal(localStorage.getItem(DISMISSAL_KEY), String(NOW));
  assert.equal(startInstallControl({ ...config, time: NOW + WEEK - 1 }).notice.hidden, true);
  assert.equal(startInstallControl({ ...config, time: NOW + WEEK }).notice.hidden, true);
  assert.equal(localStorage.getItem(DISMISSAL_KEY), String(NOW));

  localStorage.removeItem(DISMISSAL_KEY);
  const open = startInstallControl(config);
  assert.equal(open.notice.hidden, false);
  localStorage.setItem(DISMISSAL_KEY, String(NOW));
  open.events.get("storage")({ key: DISMISSAL_KEY });
  assert.equal(open.notice.hidden, true);

  const sessionStorage = memoryStorage();
  const fallback = { userAgent: PHONE, localStorage: false, sessionStorage };
  const blockedOrigin = startInstallControl(fallback);
  blockedOrigin.dismiss.click();
  assert.equal(blockedOrigin.notice.hidden, true);
  assert.equal(sessionStorage.getItem(DISMISSAL_KEY), String(NOW));
  assert.equal(startInstallControl(fallback).notice.hidden, true);

  const blockedWrite = startInstallControl({ userAgent: PHONE, sessionStorage: memoryStorage(),
    localStorage: { getItem: () => null, setItem: unavailable } });
  blockedWrite.dismiss.click();
  assert.equal(blockedWrite.sessionStorage.getItem(DISMISSAL_KEY), String(NOW));
  const blockedAll = startInstallControl({ userAgent: PHONE, localStorage: false, sessionStorage: false });
  blockedAll.dismiss.click();
  assert.equal(blockedAll.notice.hidden, true);
  blockedAll.events.get("pageshow")({ persisted: true });
  assert.equal(blockedAll.notice.hidden, true);
}

async function testMobileNativePrompt() {
  const localStorage = memoryStorage();
  const pwa = startInstallControl({ userAgent: ANDROID, localStorage });
  let timesPrompted = 0;
  let prevented = 0;
  const offer = (prompt, userChoice) => pwa.events.get("beforeinstallprompt")({
    preventDefault: () => { prevented++; },
    prompt: () => { timesPrompted++; return prompt(); },
    userChoice,
  });
  let resolveChoice;
  offer(() => new Promise((resolve) => { resolveChoice = resolve; }));
  assert.equal(prevented, 1);
  assert.equal(timesPrompted, 0);
  assert.equal(pwa.mobileButton.hidden, false);
  assert.equal(pwa.mobileFallback.hidden, false);
  pwa.mobileButton.focus();
  const firstChoice = pwa.mobileButton.click();
  await pwa.button.click();
  assert.equal(timesPrompted, 1);
  resolveChoice({ outcome: "dismissed" });
  await firstChoice;
  assert.equal(pwa.mobileFallback.hidden, false);
  assert.equal(pwa.mobileButton.hidden, true);
  assert.equal(pwa.document.activeElement, pwa.mobileFallback);
  assert.equal(localStorage.getItem(DISMISSAL_KEY), null);

  offer(() => Promise.reject(new Error("Browser rejected the prompt")));
  await pwa.mobileButton.click();
  assert.equal(pwa.mobileFallback.hidden, false);
  assert.equal(pwa.notice.hidden, false);
  offer(() => Promise.resolve(), Promise.resolve({ outcome: "accepted" }));
  await pwa.mobileButton.click();
  assert.equal(pwa.notice.hidden, true);
  assert.equal(pwa.help.hidden, true);
  assert.equal(localStorage.getItem(DISMISSAL_KEY), String(NOW));
  offer(() => Promise.resolve({ outcome: "accepted" }));
  assert.equal(prevented, 3);
  assert.equal(timesPrompted, 3);

  const installed = startInstallControl({ userAgent: ANDROID });
  installed.events.get("appinstalled")();
  assert.equal(installed.notice.hidden, true);
  assert.equal(installed.help.hidden, true);
}

Promise.all([
  testWorker(), testDesktopInstallControl(), testPlatformGuidance(), testNoticeDismissal(),
  testMobileNativePrompt(), testTourThenInstall(),
]).catch((error) => {
  console.error(error);
  process.exitCode = 1;
});
