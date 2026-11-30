"use strict";

const CACHE_PREFIX = "wg-panel-pwa-v";
// Bump this version when an offline asset changes so waiting workers keep separate caches.
const CACHE_NAME = `${CACHE_PREFIX}8`;
const OFFLINE_PAGE = "/pwa/offline";
const PUBLIC_ASSETS = new Map([
  [OFFLINE_PAGE, "text/html"],
  ["/static/pwa.css", "text/css"],
  ["/static/cabinet-admin-auth.css", "text/css"],
  ["/static/favicon.svg", "image/svg+xml"],
]);
const PANEL_PAGES = new Set([
  "/", "/login", "/register", "/forgot", "/dashboard", "/add", "/traffic", "/admin",
  "/admin/users", "/admin/devices", "/admin/family-dns", "/admin/happ-pilot",
  "/admin/happ-rules", "/family-dns/requests", "/happ/requests", "/pwa/install",
]);
const DEVICE_PAGE = /^\/device\/[a-z0-9][a-z0-9_-]{0,127}(?:\/happ)?$/;

self.addEventListener("install", (event) => {
  event.waitUntil((async () => {
    const assets = await Promise.all(Array.from(PUBLIC_ASSETS, async ([path, type]) => {
      const url = new URL(path, self.location.origin).href;
      const response = await fetch(url, { credentials: "omit", redirect: "error", cache: "reload" });
      const mime = response.headers.get("Content-Type")?.split(";", 1)[0].trim();
      const attachment = /^\s*attachment(?:\s*;|$)/i.test(response.headers.get("Content-Disposition") || "");
      if (response.status !== 200 || response.type !== "basic" || response.url !== url
          || mime !== type || attachment) {
        throw new Error("Unexpected public offline asset response");
      }
      return [url, response];
    }));
    const cache = await caches.open(CACHE_NAME);
    await Promise.all(assets.map(([url, response]) => cache.put(url, response)));
  })());
});

self.addEventListener("activate", (event) => {
  event.waitUntil((async () => {
    for (const name of await caches.keys()) {
      if (name.startsWith(CACHE_PREFIX) && name !== CACHE_NAME) await caches.delete(name);
    }
    await self.clients.claim();
  })());
});

async function networkWithOfflineFallback(request, fallback) {
  try {
    return await fetch(request);
  } catch (error) {
    const url = new URL(fallback, self.location.origin).href;
    const cached = await caches.match(url, { cacheName: CACHE_NAME });
    if (cached) return cached;
    throw error;
  }
}

self.addEventListener("fetch", (event) => {
  const request = event.request;
  if (request.method !== "GET") return;
  const url = new URL(request.url);
  if (url.origin !== self.location.origin || request.headers.has("Range")) return;

  // Private responses always come from the network, including redirects and HTTP errors.
  if (request.mode === "navigate" && (PANEL_PAGES.has(url.pathname) || DEVICE_PAGE.test(url.pathname))) {
    event.respondWith(networkWithOfflineFallback(request, OFFLINE_PAGE));
  } else if (!url.search && PUBLIC_ASSETS.has(url.pathname)) {
    event.respondWith(networkWithOfflineFallback(request, url.pathname));
  }
});
