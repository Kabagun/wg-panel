"use strict";

{
  const viewSelector = "[data-device-view]";
  let view = document.querySelector(viewSelector);
  let rendered = new URL(window.location.href);
  let pending = null;

  function setupInstaller() {
    const submit = view.querySelector(".installer-system button[type=submit]");
    if (submit) submit.hidden = true;
    const installer = view.querySelector("[data-device-installer]");
    if (!installer || rendered.searchParams.has("platform")) return;
    const ua = navigator.userAgent;
    let platform = navigator.userAgentData?.platform?.toLowerCase();
    if (/iPhone|iPad|iPod/i.test(ua) || (navigator.platform === "MacIntel" && navigator.maxTouchPoints > 1)) {
      platform = "ios";
    } else if (/Android/i.test(ua)) {
      platform = "android";
    }
    if (!["ios", "android", "macos", "linux", "windows"].includes(platform)) return;
    if (platform !== installer.dataset.browserPlatform) {
      installer.dataset.browserPlatform = platform;
      showPlatform(rendered);
    }
    const fallback = installer.querySelector(".installer-system");
    if (fallback) fallback.hidden = true;
  }

  function cancelNavigation() {
    pending?.abort();
    pending = null;
    view.removeAttribute("aria-busy");
  }

  function showPlatform(url) {
    const installer = view.querySelector("[data-device-installer]");
    if (!installer) return;
    const select = installer.querySelector("select");
    const platform = url.searchParams.get("platform") ?? installer.dataset.browserPlatform;
    const template = Array.from(installer.querySelectorAll("template[data-installer-for]"))
      .find((choice) => choice.dataset.installerFor === platform);
    if (select) {
      select.value = template ? platform : "";
      select.options[0].hidden = Boolean(template);
    }
    const downloads = installer.querySelector("[data-platform-downloads]");
    if (template) downloads.replaceChildren(template.content.cloneNode(true));
    else if (select) downloads.replaceChildren();
    const desktop = ["windows", "macos", "linux"].includes(platform);
    for (const hint of view.querySelectorAll("[data-import-for]")) {
      hint.hidden = hint.dataset.importFor !== (desktop ? "desktop" : "mobile");
    }
    for (const tab of view.querySelectorAll("[data-device-tab]")) {
      const destination = new URL(tab.href);
      if (url.searchParams.has("platform")) destination.searchParams.set("platform", platform);
      else destination.searchParams.delete("platform");
      tab.href = destination.href;
    }
    view.dispatchEvent(new Event("device-platform", {bubbles: true}));
  }

  function setPlatform() {
    const platform = view.querySelector("#installer-platform").value;
    if (!platform) return;
    cancelNavigation();
    const url = new URL(rendered);
    url.searchParams.set("platform", platform);
    if (url.href === rendered.href) return;
    window.history.pushState(null, "", url);
    rendered = url;
    showPlatform(url);
  }

  function withoutPlatform(url) {
    const result = new URL(url);
    result.searchParams.delete("platform");
    return result.href;
  }

  async function navigate(url, fromHistory, moveFocus) {
    cancelNavigation();
    if (url.href === rendered.href) return;
    if (withoutPlatform(url) === withoutPlatform(rendered)) {
      if (!fromHistory) window.history.pushState(null, "", url);
      rendered = url;
      showPlatform(url);
      return;
    }

    const request = new AbortController();
    pending = request;
    view.setAttribute("aria-busy", "true");
    try {
      const response = await fetch(url, {
        signal: request.signal,
        credentials: "same-origin",
        cache: "no-store",
        headers: {Accept: "text/html"},
      });
      if (!response.ok || response.redirected) throw new Error("Device page unavailable");
      const page = new DOMParser().parseFromString(await response.text(), "text/html");
      if (request.signal.aborted) return;
      const replacement = page.querySelector(viewSelector);
      if (!replacement || page.documentElement.lang !== document.documentElement.lang) {
        throw new Error("Device page unavailable");
      }

      if (!fromHistory) window.history.pushState(null, "", url);
      rendered = url;
      if (replacement.dataset.deviceSection !== view.dataset.deviceSection) {
        replacement.setAttribute("data-device-tab-change", "");
      }
      view.replaceWith(replacement);
      view = replacement;
      setupInstaller();
      view.dispatchEvent(new Event("device-view", {bubbles: true}));
      const anchor = url.hash === "#profile-file" ? view.querySelector("#profile-file") : null;
      if (moveFocus) {
        const focusTarget = anchor?.querySelector("summary") ?? view.querySelector("[data-device-tab][aria-current]");
        focusTarget?.focus({preventScroll: true});
      }
      anchor?.scrollIntoView({block: "start"});
    } catch {
      if (!request.signal.aborted) {
        if (fromHistory) window.location.replace(url);
        else window.location.assign(url);
      }
    } finally {
      if (pending === request) cancelNavigation();
    }
  }

  if (view && window.fetch && window.AbortController && window.HTMLTemplateElement) {
    setupInstaller();
    document.addEventListener("change", (event) => {
      if (event.target === view.querySelector("#installer-platform")) setPlatform();
    });
    document.addEventListener("submit", (event) => {
      if (event.target !== view.querySelector(".installer-system")) return;
      event.preventDefault();
      setPlatform();
    });
    document.addEventListener("click", (event) => {
      if (event.defaultPrevented || event.button !== 0 || event.ctrlKey || event.metaKey
          || event.shiftKey || event.altKey || !(event.target instanceof Element)) return;
      const link = event.target.closest("[data-device-tab], [data-device-preview]");
      if (!link || !view.contains(link)) return;
      event.preventDefault();
      navigate(new URL(link.href), false, true);
    });
    window.addEventListener("popstate", () => {
      const url = new URL(window.location.href);
      if (url.pathname !== rendered.pathname) return;
      navigate(url, true, view.contains(document.activeElement));
    });
  }
}
