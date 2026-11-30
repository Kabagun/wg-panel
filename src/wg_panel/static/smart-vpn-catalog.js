"use strict";

(() => {
  const dialog = document.getElementById("smart-proposal-dialog");
  if (!dialog?.showModal) return;

  const panel = document.getElementById("smart-site-proposal");
  const trigger = document.querySelector("[data-smart-proposal-trigger]");
  const fallbackLink = document.querySelector("[data-smart-proposal-link]");
  const form = panel.querySelector("form");
  const closeButton = form.querySelector("[data-smart-proposal-close]");
  const submitButton = form.querySelector("[type=submit]");
  const comment = form.querySelector(".smart-request-comment");
  const success = document.querySelector("[data-smart-proposal-success]");
  const formError = document.getElementById("smart-proposal-form-error");
  const fields = Object.fromEntries(["domain", "category", "reason"].map((name) => [name, {
    input: document.getElementById(`request-${name}`),
    error: document.getElementById(`request-${name}-error`),
  }]));
  const initiallyOpen = !panel.hidden;
  let submitting = false;
  let opener = trigger;

  function focusError() {
    const invalid = Object.values(fields).find(({error}) => !error.hidden);
    if (invalid?.input === fields.reason.input) comment.open = true;
    (invalid?.input ?? (!formError.hidden ? formError : fields.domain.input)).focus();
  }

  function openDialog(source = trigger) {
    opener = source;
    if (!dialog.open) dialog.showModal();
    focusError();
  }

  function setFieldError({input, error}, message) {
    error.textContent = message || "";
    error.hidden = !message;
    if (message) input.setAttribute("aria-invalid", "true");
    else input.removeAttribute("aria-invalid");
  }

  function showErrors(errors) {
    for (const [name, field] of Object.entries(fields)) setFieldError(field, errors[name]);
    formError.hidden = !errors.form;
    formError.textContent = errors.form || "";
  }

  function completeProposal(result) {
    for (const {input} of Object.values(fields)) input.value = "";
    comment.open = false;
    if (dialog.open) dialog.close();
    if (typeof result.history === "string") {
      const page = new DOMParser().parseFromString(result.history, "text/html");
      const nextHistory = page.getElementById("smart-request-history");
      if (nextHistory) document.getElementById("smart-request-history")?.replaceWith(nextHistory);
    }
    success.textContent = result.message;
  }

  function responseError(response) {
    if (response.status === 429) return form.dataset.rateError;
    if (response.redirected || [400, 401, 403].includes(response.status)) return form.dataset.accessError;
    return form.dataset.submitError;
  }

  async function submitProposal(event) {
    event.preventDefault();
    if (submitting) return;
    const body = new FormData(form);
    submitting = true;
    submitButton.disabled = true;
    form.setAttribute("aria-busy", "true");
    showErrors({});
    success.textContent = "";
    try {
      const response = await fetch(form.action, {
        method: "POST",
        credentials: "same-origin",
        headers: {Accept: "application/json"},
        body,
      });
      const result = !response.redirected && response.headers.get("Content-Type")?.includes("application/json")
        ? await response.json() : null;
      if (response.ok && result?.ok === true) {
        completeProposal(result);
        return;
      }
      showErrors(result?.errors ?? {form: responseError(response)});
    } catch {
      showErrors({form: form.dataset.submitError});
    } finally {
      submitting = false;
      submitButton.disabled = false;
      form.removeAttribute("aria-busy");
    }
    if (dialog.open) focusError();
  }

  trigger.addEventListener("click", () => openDialog());
  document.addEventListener("click", (event) => {
    if (event.defaultPrevented || event.button !== 0 || event.altKey || event.ctrlKey
        || event.metaKey || event.shiftKey) return;
    const emptyResultLink = event.target.closest("[data-smart-empty-proposal]");
    if (!emptyResultLink) return;
    event.preventDefault();
    openDialog(emptyResultLink);
  });
  closeButton.addEventListener("click", () => dialog.close());
  dialog.addEventListener("close", () => (opener.isConnected ? opener : trigger).focus({preventScroll: true}));
  for (const field of Object.values(fields)) {
    field.input.addEventListener("input", () => setFieldError(field, ""));
  }
  if (window.fetch && window.FormData && window.DOMParser) form.addEventListener("submit", submitProposal);

  dialog.append(panel);
  panel.hidden = false;
  closeButton.hidden = false;
  form.querySelector("[data-smart-proposal-cancel]").hidden = true;
  trigger.hidden = false;
  fallbackLink.hidden = true;
  if (initiallyOpen) openDialog();
})();
