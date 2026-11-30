"use strict";

{
  const releaseEndpoint = document.currentScript.dataset.release;
  const installers = () => document.querySelectorAll("[data-happ-installer]");
  let release = null;
  let request = null;
  let expires = 0;
  let expiryTimer;

  function restoreLatest() {
    release = null;
    for (const link of installers()) {
      if (!link.dataset.latestInstaller) continue;
      link.href = link.dataset.latestInstaller;
      delete link.dataset.latestInstaller;
    }
  }

  async function lookupRelease() {
    try {
      const response = await fetch(releaseEndpoint, {headers: {Accept: "application/json"}});
      if (response.ok) release = await response.json();
    } catch {
      // The original links already download the latest available build.
    } finally {
      request = null;
      expires = Date.now() + (release?.tag ? 300000 : 60000);
      if (release?.tag) expiryTimer = window.setTimeout(restoreLatest, 300000);
    }
  }

  async function showRelease() {
    if (!installers().length) return;
    if (!request && Date.now() >= expires) {
      window.clearTimeout(expiryTimer);
      restoreLatest();
      request = lookupRelease();
    }
    await request;
    for (const link of installers()) {
      const url = release?.links?.[link.dataset.happInstaller];
      if (!url || !release.tag || link.dataset.latestInstaller) continue;
      link.dataset.latestInstaller = link.href;
      link.href = url;
    }
  }

  showRelease();
  document.addEventListener("device-view", showRelease);
  document.addEventListener("device-platform", showRelease);
  document.addEventListener("visibilitychange", () => {
    if (!document.hidden) showRelease();
  });
}
