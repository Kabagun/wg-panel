"use strict";

{
  const dialog = document.querySelector("[data-cabinet-tour]");
  if (dialog && typeof dialog.show === "function") {
    const root = document.documentElement;
    const russian = root.lang === "ru";
    const say = (ru, en) => russian ? ru : en;
    const home = dialog.dataset.tourHome;
    const examplePath = dialog.dataset.tourExample;
    const storageKey = `kabagun:vpn-tour:1:${dialog.dataset.tourAccount}:${dialog.dataset.tourSession}`;
    const steps = ["devices", "choose", "routing", "compare", "name", "profile", "settings", "catalog", "account"];
    const catalogPaths = ["/happ/requests", "/admin/happ-rules"];
    const close = dialog.querySelector("[data-tour-close]");
    const back = dialog.querySelector("[data-tour-back]");
    const next = dialog.querySelector("[data-tour-next]");
    const title = dialog.querySelector("#cabinet-tour-title");
    const description = dialog.querySelector("#cabinet-tour-description");
    const installGuide = dialog.querySelector("[data-tour-install-guide]");
    const feedback = dialog.querySelector("[data-tour-feedback]");
    const count = dialog.querySelector("[data-tour-count]");
    const ring = dialog.querySelector("[data-tour-ring]");
    const pointer = dialog.querySelector("[data-tour-pointer]");
    const card = dialog.querySelector("[data-tour-card]");
    const routingSlot = document.querySelector("[data-tour-routing-slot]");
    const forwardLink = document.querySelector("[data-tour-forward]");
    const mobile = window.matchMedia("(max-width: 760px)");
    const compact = window.matchMedia("(max-width: 760px), (pointer: coarse) and (max-width: 1024px)");
    const reducedMotion = window.matchMedia("(prefers-reduced-motion: reduce)");
    const body = document.body;
    const inert = [];
    const shownFallbacks = [];
    let activeAction = null;
    let originalHref = null;
    let descriptions = [];
    let progress = null;
    let trigger = null;
    let busy = false;
    let frame = 0;
    let layoutFrame = 0;
    let observed = null;
    let watched = null;
    let tracking = false;
    let coachAnimation = null;
    let shownStep = null;

    function store(key, value) {
      try {
        if (value) sessionStorage.setItem(key, JSON.stringify(value));
        else sessionStorage.removeItem(key);
      } catch {
        // The isolated example still has ordinary navigation when tab storage is unavailable.
      }
    }

    function read(key) {
      try { return JSON.parse(sessionStorage.getItem(key)); } catch { return null; }
    }

    function sample(screen) {
      return `${examplePath}?screen=${screen}`;
    }

    function currentExample() {
      return document.querySelector("[data-example-workspace]")?.dataset.exampleScreen;
    }

    function safeReturn(value) {
      if (typeof value !== "string" || !value.startsWith("/") || value.startsWith("//")) return null;
      try {
        const url = new URL(value, location.origin);
        const allowed = /^\/(?:dashboard|add|traffic|happ\/requests|family-dns\/requests|pwa\/install|admin(?:\/(?:users(?:\/[a-z0-9-]{1,32}\/edit)?|devices|happ-rules|happ-pilot))?|device\/[a-z0-9_-]{1,128}(?:\/happ)?)$/;
        if (url.origin !== location.origin || !allowed.test(url.pathname)) return null;
        const options = {
          client_app: /^(?:happ|wireguard)$/,
          section: /^(?:connect|settings|modes)$/,
          platform: /^(?:windows|ios|android|macos|linux)$/,
          mode: /^(?:all|custom|by-ru-direct|dns-trial)$/,
          transport: /^(?:wireguard|vless-reality|hysteria2)$/,
          rename: /^1$/,
          preview: /^1$/,
          status: /^(?:all|active|paused|pending|attention|revoking)$/,
        };
        const query = new URLSearchParams();
        for (const [key, val] of url.searchParams) {
          if (Object.hasOwn(options, key) && options[key].test(val)) query.append(key, val);
        }
        const hash = /^#(?:profile-file|cleanup-help|shared-domain-table|catalog-results)$/.test(url.hash) ? url.hash : "";
        return url.pathname + (query.size ? "?" + query : "") + hash;
      } catch { return null; }
    }

    function draftFields() {
      const byPage = {
        "/add": ["client_app", "device"],
        "/happ/requests": ["domain", "category", "q"],
        "/admin/happ-rules": ["domain", "q"],
        "/family-dns/requests": ["domain", "category", "q"],
      };
      const fields = byPage[location.pathname] ?? [];
      return [...document.querySelectorAll("#main form input, #main form select, #main form textarea")]
        .filter((field) => fields.includes(field.name) || (field.name === "display_label" && /^\/device\//.test(location.pathname)))
        .filter((field) => !field.disabled && !field.readOnly
          && !["hidden", "password", "file"].includes(field.type));
    }

    function draftSnapshot() {
      const fields = draftFields();
      return fields.flatMap((field, index) => {
        if (field.type === "radio" || field.type === "checkbox") {
          return field.checked !== field.defaultChecked ? [{index, name: field.name, checked: field.checked}] : [];
        }
        const original = field instanceof HTMLSelectElement
          ? [...field.options].find((option) => option.defaultSelected)?.value ?? field.options[0]?.value
          : field.defaultValue;
        return field.value !== original ? [{index, name: field.name, value: field.value.slice(0, 256)}] : [];
      });
    }

    function restoreDraft() {
      const saved = read(storageKey + ":return");
      if (!saved || saved.route !== startRoute()) return;
      store(storageKey + ":return", null);
      const fields = draftFields();
      for (const entry of saved.drafts ?? []) {
        const field = fields[entry.index];
        if (!field || field.name !== entry.name) continue;
        if (typeof entry.checked === "boolean" && ["radio", "checkbox"].includes(field.type)) field.checked = entry.checked;
        else if (typeof entry.value === "string" && !["radio", "checkbox"].includes(field.type)) field.value = entry.value;
        field.dispatchEvent(new Event("change", {bubbles: true}));
      }
    }

    function startRoute() {
      return safeReturn(location.pathname + location.search + location.hash);
    }

    function emit(state, reason) {
      root.dataset.cabinetTourState = state;
      window.dispatchEvent(new CustomEvent(state === "settled" ? "cabinet-tour-finished" : "cabinet-tour-started",
        {detail: {reason}}));
    }

    async function record(action) {
      const data = new URLSearchParams({action, csrf_token: dialog.querySelector('[name="csrf_token"]').value});
      const request = new AbortController();
      const deadline = window.setTimeout(() => request.abort(), 5000);
      try {
        const response = await fetch(dialog.dataset.tourStateUrl, {
          method: "POST", body: data, credentials: "same-origin", redirect: "error", signal: request.signal,
        });
        if (!response.ok) throw new Error("Tour state unavailable");
        return await response.json();
      } finally { window.clearTimeout(deadline); }
    }

    function visible(element) {
      if (!element || element.hidden || getComputedStyle(element).visibility !== "visible") return false;
      const bounds = element.getBoundingClientRect();
      return bounds.width > 0 && bounds.height > 0;
    }

    function anchor(name, scope = document) {
      return [...scope.querySelectorAll(`[data-tour-anchor="${name}"]`)].find(visible);
    }

    function findTarget(name) {
      if (name === "catalog-area") {
        return anchor(name) ?? document.querySelector(".smart-catalog-search") ?? document.querySelector("#main .page-heading");
      }
      const dock = mobile.matches && document.querySelector(".mobile-dock");
      for (const scope of dock ? [dock, document] : [document]) {
        const target = anchor(name, scope);
        if (target) return target;
        for (const fallback of scope.querySelectorAll(`[data-tour-fallback="${name}"]`)) {
          fallback.hidden = false;
          if (visible(fallback)) {
            shownFallbacks.push(fallback);
            return fallback;
          }
          fallback.hidden = true;
        }
      }
      return name === "home" ? document.querySelector(".mobile-brand") : null;
    }

    function releaseStep() {
      observed?.removeAttribute("data-tour-highlight");
      if (originalHref !== null && activeAction) activeAction.setAttribute("href", originalHref);
      for (const [element, previous] of descriptions) {
        if (previous === null) element.removeAttribute("aria-describedby");
        else element.setAttribute("aria-describedby", previous);
      }
      descriptions = [];
      activeAction = null;
      originalHref = null;
      for (const element of inert.splice(0)) element.inert = false;
      for (const fallback of shownFallbacks.splice(0)) fallback.hidden = true;
    }

    function restorePage() {
      releaseStep();
      delete root.dataset.tourLayout;
      if (dialog.parentElement !== body) body.append(dialog);
    }

    function isolate(elements) {
      const keep = [dialog, ...elements.filter(Boolean)];
      function walk(parent) {
        for (const child of parent.children) {
          if (keep.includes(child) || child.inert || /^(SCRIPT|STYLE|TEMPLATE)$/.test(child.tagName)) continue;
          if (keep.some((item) => child.contains(item))) walk(child);
          else { child.inert = true; inert.push(child); }
        }
      }
      walk(body);
    }

    function describe(element) {
      if (!element) return;
      const previous = element.getAttribute("aria-describedby");
      descriptions.push([element, previous]);
      element.setAttribute("aria-describedby", [previous, description.id].filter(Boolean).join(" "));
    }

    function stepContent() {
      const {step, revealed, app} = progress;
      const kind = app === "wireguard" ? "WireGuard" : "Happ";
      if (step === "intro") return [null, say("Показать, как пользоваться кабинетом?", "Would you like a quick tour?"),
        say("Посмотрим, как работают Happ и WireGuard, и откроем профиль учебного устройства.", "Explore Happ and WireGuard, then open a sample device profile."),
        false, say("Начать обзор", "Start tour")];
      if (step === "welcome") return ["home", say("Обзор кабинета", "Cabinet guide"),
        say("Перейдите к устройствам, чтобы начать обзор.", "Open Devices to start the guide."), true];
      if (step === "devices") return ["add", say("Попробуйте на примере", "Try an example"),
        mobile.matches
          ? say("Устройства добавляют кнопкой «+» внизу. Попробуйте подключение на учебном устройстве.", "Use the + at the bottom to add a device. Try connecting a sample device.")
          : say("Новые подключения начинаются с кнопки «Добавить устройство». Попробуйте на учебном устройстве.", "New connections start with Add device. Try it with a sample device."),
        true, say("Открыть учебный пример", "Open sample device")];
      if (step === "choose") return ["app-choice", say("Сравним приложения", "Compare the apps"),
        say("«Далее» покажет сначала Happ, затем WireGuard. Можно начать с любой карточки.", "Next shows Happ, then WireGuard. You can also start with either card."),
        false, forwardLink.textContent.trim()];
      if (routingSlot) return ["routing-demo", say("Как работает " + kind, "How " + kind + " works"),
        app === "happ" ? say("Переключайте режимы и тумблер VPN. Линии показывают, как откроется каждый сайт.", "Try the modes and the VPN switch. Follow the lines to see how each site connects.")
          : say("Попробуйте выключить и включить VPN. Посмотрите, куда идут линии от сайтов.", "Turn VPN off and on and follow the lines from the sites."),
        false, forwardLink.textContent.trim()];
      if (step === "name") return ["sample-open", say("Имя устройства", "Device name"),
        say("Имя уже заполнено. Нажмите «Посмотреть профиль».", "The example has a name. Select View profile."), true];
      if (step === "profile") return revealed
        ? ["settings-tab", say("Настройки", "Settings"), say("Откройте вкладку «Настройки».", "Open the Settings tab."), true]
        : ["profile-action", say(`Профиль ${kind}`, `${kind} profile`),
          say("Можно нажать кнопку профиля, чтобы посмотреть пояснение.", "Select the profile action to see what it does."), true, say("Где настройки?", "Where are settings?")];
      if (step === "settings") return revealed
        ? ["sites", say("Сайты через VPN", "Sites through VPN"), say("Откройте список сайтов.", "Open the site list."), true]
        : ["device-settings", say("Настройки устройства", "Device settings"),
          say("На этой вкладке находятся имя и параметры устройства.", "This tab shows the device name and settings."), false, say("Где список сайтов?", "Where is the site list?")];
      if (step === "catalog") return revealed
        ? ["account", say("Аккаунт", "Account"), say("Нажмите на аватар вверху.", "Select the avatar at the top."), true]
        : ["catalog-area", say("Сайты через VPN", "Sites through VPN"),
          say("В списке можно найти сервис или домен, который открывается через «Умный VPN».", "The site list lets you look up services and domains that use Smart VPN."), false, say("Где аккаунт?", "Where is my account?")];
      return ["account-info", say("Обзор пройден", "Guide complete"),
        say("Обзор можно повторить из аккаунта.", "You can replay this guide from your account."), false, say("Завершить обзор", "Finish guide")];
    }

    function showInstallGuide() {
      const link = document.querySelector("[data-pwa-install]:not([hidden]) [data-pwa-fallback]");
      const platform = link && new URL(link.href).searchParams.get("platform");
      installGuide.hidden = progress.step !== "account" || !["ios", "android"].includes(platform);
      if (installGuide.hidden) return;
      installGuide.href = link.href;
      const instruction = platform === "ios"
        ? say("В Safari нажмите «Поделиться» → «На экран Домой».", "In Safari, tap Share → Add to Home Screen.")
        : say("В меню браузера нажмите «Установить приложение» или «Добавить на главный экран».", "In the browser menu, tap Install app or Add to home screen.");
      description.textContent = instruction + " " + say("Вернуться к установке можно через меню аккаунта → «Установить кабинет».", "To install later, open the account menu and select Install panel.");
    }

    function placeGuide(region) {
      let layout = null;
      let parent = body;
      let before = null;
      if (compact.matches) {
        region?.setAttribute("data-tour-highlight", "");
        if (!region) layout = "center";
        else if (region.closest("#main")) {
          layout = "inline";
          if (routingSlot && !routingSlot.hidden) {
            if (routingSlot.style.height) routingSlot.style.removeProperty("height");
            parent = routingSlot;
          } else {
            before = region.closest(".cabinet-example-tabs, form") ?? region;
            parent = before.parentElement;
          }
        } else layout = region.closest(".mobile-dock") ? "above-dock" : "bottom";
      }

      if (layout !== (root.dataset.tourLayout ?? null)) {
        if (layout) {
          root.dataset.tourLayout = layout;
          card.style.width = card.style.height = card.style.maxHeight = "";
          card.style.left = card.style.top = "";
          ring.hidden = pointer.hidden = true;
        } else delete root.dataset.tourLayout;
      }
      if (dialog.parentElement !== parent || (before && dialog.nextElementSibling !== before)) {
        parent.insertBefore(dialog, before);
      }
    }

    function position() {
      if (!dialog.open || compact.matches || root.dataset.tourLayout) return;
      const viewport = dialog.getBoundingClientRect();
      const edge = 12;
      const gap = 13;
      const clip = (value, min, max) => Math.max(min, Math.min(value, max));
      card.style.maxHeight = "";
      const slot = routingSlot && !routingSlot.hidden ? routingSlot : null;
      card.style.width = slot ? Math.min(slot.clientWidth, 350) + "px" : "";
      const width = card.offsetWidth;
      const height = card.offsetHeight;
      if (slot) slot.style.height = height + "px";
      const rect = observed?.getBoundingClientRect();
      let x = (viewport.width - width) / 2;
      let y = (viewport.height - height) / 2;
      let arrow = null;
      const targetVisible = rect && rect.right > 0 && rect.bottom > 0
        && rect.left < viewport.width && rect.top < viewport.height;
      ring.hidden = !targetVisible;
      const bounds = targetVisible ? {
        left: clip(rect.left - 4, 2, viewport.width - 2),
        right: clip(rect.right + 4, 2, viewport.width - 2),
        top: clip(rect.top - 4, 2, viewport.height - 2),
        bottom: clip(rect.bottom + 4, 2, viewport.height - 2),
      } : null;
      if (bounds) Object.assign(ring.style, {
        left: bounds.left + "px", top: bounds.top + "px",
        width: bounds.right - bounds.left + "px", height: bounds.bottom - bounds.top + "px",
      });
      if (slot) {
        const slotBounds = slot.getBoundingClientRect();
        x = slotBounds.left - viewport.left;
        y = slotBounds.top - viewport.top;
      } else if (bounds) {
        const {left, right, top, bottom} = bounds;
        const centerX = (left + right) / 2;
        const centerY = (top + bottom) / 2;
        x = clip(centerX - width / 2, edge, viewport.width - width - edge);
        const arrowX = clip(centerX, x + 12, x + width - 12);
        const below = viewport.height - bottom - gap - edge;
        const above = top - gap - edge;
        if (Math.max(above, below) >= height || Math.max(left, viewport.width - right) < width + gap + edge) {
          const useBelow = below >= above;
          card.style.maxHeight = Math.max(50, useBelow ? below : above) + "px";
          y = useBelow ? bottom + gap : top - gap - card.offsetHeight;
          arrow = [arrowX, useBelow ? y : y + card.offsetHeight, useBelow ? 45 : 225];
        } else {
          const useRight = viewport.width - right >= left;
          x = useRight ? right + gap : left - gap - width;
          y = clip(centerY - height / 2, edge, viewport.height - height - edge);
          arrow = [useRight ? x : x + width, clip(centerY, y + 12, y + height - 12), useRight ? -45 : 135];
        }
      }
      dialog.classList.toggle("is-unanchored", !targetVisible);
      card.style.left = x + "px";
      card.style.top = y + "px";
      pointer.hidden = !arrow;
      if (arrow) {
        pointer.style.left = arrow[0] + "px";
        pointer.style.top = arrow[1] + "px";
        pointer.style.setProperty("--tour-pointer-angle", arrow[2] + "deg");
      }
    }

    function schedulePosition() {
      if (tracking && !frame) {
        frame = requestAnimationFrame(() => {
          frame = 0;
          position();
        });
      }
    }

    const observer = typeof ResizeObserver === "function" ? new ResizeObserver(schedulePosition) : null;

    function trackPosition(needed) {
      const target = needed ? observed : null;
      if (watched !== target) {
        if (watched) observer?.unobserve(watched);
        if (target) observer?.observe(target);
        watched = target;
      }
      if (needed === tracking) return;
      tracking = needed;
      const listen = needed ? "addEventListener" : "removeEventListener";
      window[listen]("scroll", schedulePosition, {capture: true, passive: true});
      window[listen]("resize", schedulePosition);
      window.visualViewport?.[listen]("resize", schedulePosition);
      if (!needed && frame) {
        cancelAnimationFrame(frame);
        frame = 0;
      }
    }

    function revealIfNeeded(element, inset = 12) {
      const rect = element.getBoundingClientRect();
      const top = window.visualViewport?.offsetTop ?? 0;
      const bottom = top + (window.visualViewport?.height ?? innerHeight);
      if (rect.top >= top + inset && rect.bottom <= bottom - inset) return;
      element.scrollIntoView({block: "nearest", inline: "nearest",
        behavior: reducedMotion.matches ? "instant" : "smooth"});
    }

    function stopCoachAnimation() {
      coachAnimation?.cancel();
      coachAnimation = null;
    }

    function animateCoach(first) {
      stopCoachAnimation();
      if (reducedMotion.matches || !card.animate) return;
      coachAnimation = card.animate([
        {opacity: first ? 0.7 : 0.92, transform: first ? "translateY(6px)" : "translateY(3px)"},
        {opacity: 1, transform: "none"},
      ], {duration: first ? 200 : 150, easing: "ease-out"});
    }

    function stepKey({step, revealed}) {
      return step + ":" + Boolean(revealed);
    }

    function showStep(focus = true) {
      const previousFocus = dialog.contains(document.activeElement) ? document.activeElement : null;
      releaseStep();
      const viewingRoutes = progress.step === "routing" || progress.step === "compare";
      if (routingSlot) routingSlot.hidden = !viewingRoutes;
      dialog.classList.toggle("is-routing", viewingRoutes);
      const [name, text, help, isAction, nextLabel] = stepContent();
      const target = name ? findTarget(name) : null;
      const region = name === "profile-action" ? target?.closest("details") : target;
      if (isAction) activeAction = target;
      if (progress.step === "devices" && target) {
        originalHref = target.getAttribute("href");
        target.href = sample("choose");
      }
      if (progress.step === "choose") {
        for (const option of target?.querySelectorAll("[data-tour-app]") ?? []) describe(option);
      } else describe(activeAction);
      title.textContent = text;
      description.textContent = help;
      showInstallGuide();
      feedback.textContent = "";
      const intro = progress.step === "intro";
      dialog.classList.toggle("is-intro", intro);
      count.textContent = intro || progress.step === "welcome" ? ""
        : say(`Шаг ${steps.indexOf(progress.step) + 1} из ${steps.length}`, `Step ${steps.indexOf(progress.step) + 1} of ${steps.length}`);
      back.hidden = progress.step === "devices";
      back.textContent = intro ? say("Пропустить", "Skip") :
        progress.step === "welcome" ? say("Остаться здесь", "Stay here") : say("Назад", "Back");
      next.hidden = !nextLabel;
      next.textContent = nextLabel ?? "";
      placeGuide(region);
      isolate([region, document.querySelector("[data-example-exit]")]);
      const first = !dialog.open;
      if (first) dialog.show();
      observed = region;
      trackPosition(!compact.matches);
      position();
      const currentStep = stepKey(progress);
      if (focus) {
        title.focus({preventScroll: true});
        if (root.dataset.tourLayout === "inline") revealIfNeeded(title);
        else if (target && !compact.matches && !viewingRoutes) revealIfNeeded(target);
        if (first || shownStep !== currentStep) animateCoach(first);
      } else if (previousFocus && document.activeElement !== previousFocus && visible(previousFocus)) {
        previousFocus.focus({preventScroll: true});
      }
      shownStep = currentStep;
    }

    function save() {
      store(storageKey, progress);
    }

    function setStep(step, navigate, focus = true) {
      if (!progress) return;
      progress.step = step;
      progress.revealed = false;
      save();
      if (navigate) location.assign(navigate);
      else showStep(focus);
    }

    function resume(saved) {
      if (!saved || !["intro", "welcome", ...steps].includes(saved.step)) return false;
      if (safeReturn(saved.origin) !== saved.origin) saved.origin = home;
      const screen = currentExample();
      const catalog = screen === "catalog" || catalogPaths.includes(location.pathname);
      let step;
      if (saved.step === "intro" && startRoute() === saved.origin) step = "intro";
      else if (saved.step === "welcome" && startRoute() === saved.origin && location.pathname !== home) step = "welcome";
      else if (catalog) step = saved.step === "account" ? "account" : "catalog";
      else if (screen) {
        const section = screen.split("-")[1];
        step = screen === "choose" ? "choose" : section ?? "profile";
        if (screen !== "choose") saved.app = screen.startsWith("wireguard") ? "wireguard" : "happ";
      } else if (location.pathname === home) step = "devices";
      else if (startRoute() === saved.origin || saved.step === "welcome") step = "welcome";
      else return false;
      if (step !== saved.step) saved.revealed = false;
      if (step === "catalog" && saved.revealed && !mobile.matches) step = "account";
      saved.step = step;
      if (saved.app !== "wireguard") saved.app = "happ";
      progress = saved;
      if (step === "account" && mobile.matches) {
        const menu = document.querySelector(".mobile-account");
        if (menu) menu.open = true;
      }
      emit("active", "resume");
      save();
      showStep(!dialog.open || shownStep !== stepKey(saved));
      return true;
    }

    function start() {
      const origin = currentExample() ? home : startRoute() ?? home;
      progress = {step: "intro", origin, drafts: draftSnapshot(), app: "happ"};
      save();
      emit("active", "start");
      showStep();
    }

    function suspendGuide() {
      stopCoachAnimation();
      trackPosition(false);
      if (layoutFrame) {
        cancelAnimationFrame(layoutFrame);
        layoutFrame = 0;
      }
    }

    function closeGuide() {
      suspendGuide();
      dialog.close();
      restorePage();
      observed = null;
      shownStep = null;
    }

    async function finish(reason) {
      if (!progress || busy) return;
      if (navigator.onLine === false) {
        feedback.textContent = say("Подключитесь к интернету и попробуйте снова.", "Connect to the internet and try again.");
        schedulePosition();
        return;
      }
      busy = true;
      try {
        await record(reason);
      } catch {
        feedback.textContent = say("Не удалось сохранить результат. Попробуйте ещё раз.", "Could not save your progress. Try again.");
        schedulePosition();
        return;
      } finally { busy = false; }
      const {origin, drafts} = progress;
      progress = null;
      save();
      closeGuide();
      emit("settled", reason);
      if (navigator.onLine !== false && startRoute() !== origin) {
        store(storageKey + ":return", {route: origin, drafts});
        location.replace(safeReturn(origin) ?? home);
      } else (visible(trigger) ? trigger : document.getElementById("main"))?.focus({preventScroll: true});
    }

    function goBack() {
      const {step, app, revealed} = progress;
      if (step === "intro" || step === "welcome") { finish("skip"); return; }
      if (revealed) {
        progress.revealed = false;
        save();
        showStep();
        return;
      }
      const otherApp = app === "happ" ? "wireguard" : "happ";
      const origins = {
        choose: ["devices", home], routing: ["choose", sample("choose")],
        compare: ["routing", sample(otherApp + "-routing")], name: ["compare", sample(otherApp + "-compare")],
        profile: ["name", sample(app + "-name")],
        settings: ["profile", sample(app)], catalog: ["settings", sample(app + "-settings")], account: ["catalog", null],
      };
      if (origins[step]) setStep(...origins[step]);
    }

    document.addEventListener("click", (event) => {
      if (!(event.target instanceof Element)) return;
      const launch = event.target.closest("[data-tour-start]");
      if (launch && !progress && !busy) {
        trigger = launch;
        const menu = launch.closest(".mobile-account");
        if (menu) menu.open = false;
        start();
        return;
      }
      if (!progress || event.defaultPrevented) return;
      if (event.target.closest("[data-example-exit]")) {
        event.preventDefault();
        finish("skip");
        return;
      }
      if (event.button !== 0 || event.altKey || event.ctrlKey || event.metaKey || event.shiftKey) return;
      if (progress.step === "choose") {
        const app = event.target.closest("[data-tour-app]")?.dataset.tourApp;
        if (app === "happ" || app === "wireguard") {
          progress.app = app;
          progress.step = "routing";
          save();
        }
        return;
      }
      if (!activeAction?.contains(event.target)) return;
      const {step, revealed} = progress;
      if (step === "catalog" && revealed) {
        window.setTimeout(() => setStep("account"), 0);
        return;
      }
      const following = {welcome: "devices", devices: "choose", name: "profile", profile: "settings", settings: "catalog"};
      if (following[step] && (revealed || !["profile", "settings"].includes(step))) {
        progress.step = following[step];
        progress.revealed = false;
        save();
      }
    }, true);

    close.addEventListener("click", () => finish("skip"));
    back.addEventListener("click", goBack);
    next.addEventListener("click", () => {
      if (progress.step === "intro") setStep(location.pathname === home ? "devices" : "welcome");
      else if (progress.step === "devices") setStep("choose", sample("choose"));
      else if (forwardLink) location.assign(forwardLink.href);
      else if (progress.step === "account") finish("complete");
      else if (progress.step === "catalog" && !mobile.matches) setStep("account");
      else {
        progress.revealed = true;
        save();
        showStep();
      }
    });
    document.addEventListener("keydown", (event) => {
      if (!progress || event.defaultPrevented || event.altKey || event.ctrlKey || event.metaKey) return;
      if (event.key === "Escape") {
        event.preventDefault();
        finish("skip");
        return;
      }
      if (event.key !== "Tab") return;
      const viewingRoutes = routingSlot && !routingSlot.hidden;
      const controls = viewingRoutes ? "button:not(:disabled), details > summary" : "[data-tour-app], input[type=search]";
      const items = [
        activeAction, ...observed?.querySelectorAll(controls) ?? [],
        document.querySelector("[data-example-exit]"), close, installGuide, back, next,
      ].filter(visible);
      if (!items.length) return;
      const index = items.indexOf(document.activeElement);
      const nextIndex = event.shiftKey ? (index <= 0 ? items.length - 1 : index - 1) : (index + 1) % items.length;
      event.preventDefault();
      const item = items[nextIndex];
      item.focus({preventScroll: true});
      if (viewingRoutes && !compact.matches && card.contains(item)) revealIfNeeded(routingSlot);
      else if (viewingRoutes || root.dataset.tourLayout === "inline") revealIfNeeded(item);
    });

    function refreshLayout() {
      if (!progress || layoutFrame) return;
      layoutFrame = requestAnimationFrame(() => {
        layoutFrame = 0;
        if (!progress) return;
        stopCoachAnimation();
        if (progress.step === "catalog" && progress.revealed && !mobile.matches) setStep("account", null, false);
        else showStep(false);
      });
    }

    compact.addEventListener("change", refreshLayout);
    mobile.addEventListener("change", refreshLayout);
    reducedMotion.addEventListener("change", () => { if (reducedMotion.matches) stopCoachAnimation(); });
    window.addEventListener("appinstalled", () => {
      if (progress) {
        showInstallGuide();
        schedulePosition();
      }
    });
    // Keep the last complete layout in the back-forward cache. Restore or remove
    // it on pageshow after checking the current tab's progress.
    window.addEventListener("pagehide", suspendGuide);
    window.addEventListener("pageshow", (event) => {
      if (!event.persisted) return;
      restoreDraft();
      if (!resume(read(storageKey))) {
        progress = null;
        closeGuide();
        emit("settled", "resume-ended");
      }
    });
    for (const button of document.querySelectorAll("[data-tour-start]")) button.hidden = false;

    async function initialize() {
      restoreDraft();
      if (resume(read(storageKey))) return;
      store(storageKey, null);
      if (dialog.dataset.tourFirstVisit !== "true" || currentExample()) {
        emit("settled", "seen");
        return;
      }
      busy = true;
      emit("pending", "claim");
      try {
        if ((await record("claim")).start === true) start();
        else emit("settled", "claimed-elsewhere");
      } catch {
        emit("settled", "unavailable");
      } finally { busy = false; }
    }
    initialize();
  } else if (dialog) {
    document.documentElement.dataset.cabinetTourState = "settled";
    window.dispatchEvent(new CustomEvent("cabinet-tour-finished", {detail: {reason: "unavailable"}}));
  }
}
