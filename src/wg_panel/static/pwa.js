"use strict";

{
  const worker = document.currentScript?.dataset.pwaWorker;
  if (worker && "serviceWorker" in navigator) {
    navigator.serviceWorker.register(worker, { scope: "/", updateViaCache: "none" })
      .catch(() => { /* Ordinary panel navigation works without a service worker. */ });
  }

  function mobilePlatform() {
    const os = navigator.userAgentData?.platform;
    const agent = navigator.userAgent || "";
    const desktopIpad = (navigator.platform === "MacIntel" && navigator.maxTouchPoints > 1)
      || /\bMacintosh\b.*\bMobile\//i.test(agent);
    if (os === "iOS" || desktopIpad || /\b(iPhone|iPad|iPod)\b/.test(agent)) return "ios";
    if (os === "Android" || /\bAndroid\b/.test(agent)) return "android";
    return null;
  }

  const account = document.currentScript?.dataset.account;
  const dismissalKey = account ? `wg-panel:pwa-install-v3:${account}` : "wg-panel:pwa-install-dismissed-v2";
  const storageTypes = ["localStorage", "sessionStorage"];

  let dismissedHere = false;
  function dismissed() {
    if (dismissedHere) return true;
    return storageTypes.some((type) => {
      try {
        return Boolean(window[type].getItem(dismissalKey));
      } catch { /* Storage can be blocked by browser settings. */ }
      return false;
    });
  }

  function rememberDismissal() {
    dismissedHere = true;
    const timestamp = String(Date.now());
    for (const type of storageTypes) {
      try {
        window[type].setItem(dismissalKey, timestamp);
        break;
      } catch { /* Try tab storage if origin storage cannot be written. */ }
    }
  }

  function hideControl(element) {
    if (element.hidden) return;
    const focused = element.contains(document.activeElement);
    element.hidden = true;
    if (focused) document.getElementById("main")?.focus({ preventScroll: true });
  }

  const notice = document.querySelector("[data-pwa-notice]");
  const controls = [...document.querySelectorAll("[data-pwa-install]"), notice].filter(Boolean).map((root) => ({
    root,
    button: root.querySelector("[data-pwa-prompt]"),
    fallback: root.querySelector("[data-pwa-fallback]"),
  }));
  const standalone = window.matchMedia("(display-mode: standalone)").matches || navigator.standalone;
  const platform = mobilePlatform();
  if (standalone || !platform) {
    controls.forEach(({ root }) => hideControl(root));
  } else if (controls.length) {
    for (const { root, fallback } of controls) {
      const guide = new URL(fallback.href);
      guide.searchParams.set("platform", platform);
      fallback.href = guide.href;
      if (root !== notice) root.hidden = false;
    }
    if (notice) {
      const tourIsSettled = () => !account || document.documentElement.dataset.cabinetTourState === "settled";
      notice.hidden = !tourIsSettled() || dismissed();
      window.addEventListener("cabinet-tour-started", () => { notice.hidden = true; });
      window.addEventListener("cabinet-tour-finished", () => {
        notice.hidden = dismissed() || Boolean(installed) || window.matchMedia("(display-mode: standalone)").matches;
      });
      notice.querySelector("[data-pwa-ios-tip]").hidden = platform !== "ios";
      notice.querySelector("[data-pwa-dismiss]").addEventListener("click", () => {
        rememberDismissal();
        hideControl(notice);
      });
      window.addEventListener("storage", (event) => {
        if (event.key === dismissalKey && dismissed()) hideControl(notice);
      });
      window.addEventListener("pageshow", (event) => {
        if (event.persisted && dismissed()) hideControl(notice);
      });
    }

    let installPrompt;
    let prompting = false;
    let installed = false;

    function syncPrompt() {
      for (const { root, button, fallback } of controls) {
        const showButton = Boolean(installPrompt);
        const active = document.activeElement;
        button.hidden = !showButton;
        fallback.hidden = showButton && root !== notice;
        if (!root.hidden && fallback.hidden && active === fallback) button.focus();
        if (!root.hidden && button.hidden && active === button) fallback.focus();
      }
    }

    function finishInstall() {
      if (installed) return;
      installed = true;
      installPrompt = undefined;
      rememberDismissal();
      controls.forEach(({ root }) => hideControl(root));
    }

    window.addEventListener("beforeinstallprompt", (event) => {
      if (installed || typeof event.prompt !== "function") return;
      event.preventDefault();
      installPrompt = event;
      syncPrompt();
    });

    for (const { root, button } of controls) {
      button.addEventListener("click", async () => {
        if (!installPrompt || prompting || root.hidden) return;
        const prompt = installPrompt;
        installPrompt = undefined;
        prompting = true;
        try {
          const choice = (await prompt.prompt()) ?? await prompt.userChoice;
          if (choice?.outcome === "accepted") finishInstall();
        } catch {
          // Restore manual guidance when the native prompt fails.
        } finally {
          prompting = false;
          syncPrompt();
        }
      });
    }

    window.addEventListener("appinstalled", finishInstall);
  }
}
