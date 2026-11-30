"use strict";

(() => {
  const form = document.querySelector("form.smart-catalog-search");
  const results = document.getElementById("catalog-results");
  if (!form || !results || !window.fetch || !window.AbortController) return;

  const input = form.elements.q;
  const status = form.querySelector("[data-search-status]");
  let shown = input.defaultValue;
  let timer;
  let pending;

  function cancel() {
    clearTimeout(timer);
    pending?.abort();
    results.removeAttribute("aria-busy");
  }

  async function update() {
    const query = input.value.trim();
    if (query === shown) return;
    const url = new URL(location.href);
    if (query) url.searchParams.set("q", query);
    else url.searchParams.delete("q");
    const fragment = new URL(form.action);
    if (query) fragment.searchParams.set("q", query);
    fragment.searchParams.set("view", "results");
    const controller = new AbortController();
    pending = controller;
    results.setAttribute("aria-busy", "true");
    try {
      const response = await fetch(fragment, {signal: controller.signal, redirect: "error"});
      if (!response.ok) throw new Error("Catalog unavailable");
      const page = new DOMParser().parseFromString(await response.text(), "text/html");
      const next = page.getElementById(results.id);
      if (!next) throw new Error("Missing catalog results");
      if (controller.signal.aborted) return;
      results.replaceChildren(...next.childNodes);
      shown = query;
      history.replaceState(history.state, "", url);
      status.classList.add("sr-only");
      status.textContent = next.dataset.summary;
    } catch {
      if (!controller.signal.aborted) {
        status.classList.remove("sr-only");
        status.textContent = form.dataset.searchError;
      }
    } finally {
      if (pending === controller) {
        pending = null;
        results.removeAttribute("aria-busy");
      }
    }
  }

  function schedule() {
    cancel();
    status.classList.add("sr-only");
    status.textContent = "";
    if (input.value.trim() === shown) return;
    if (input.value.trim()) timer = setTimeout(update, 300);
    else update();
  }

  input.addEventListener("compositionstart", cancel);
  input.addEventListener("input", (event) => {
    if (!event.isComposing) schedule();
  });
  input.addEventListener("compositionend", schedule);
  form.addEventListener("submit", (event) => {
    event.preventDefault();
    cancel();
    update();
  });
})();
