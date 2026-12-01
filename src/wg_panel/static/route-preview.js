"use strict";

{
  const preview = document.querySelector("[data-route-preview]");
  const form = preview?.closest("form");
  if (preview) {
    const viewport = preview.querySelector("[data-route-viewport]");
    const graph = preview.querySelector("[data-route-lines]");
    const title = preview.querySelector("[data-route-title]");
    const modes = preview.querySelector("[data-route-modes]");
    const buttons = Array.from(preview.querySelectorAll("button[data-route-mode]"));
    const wireguardHint = preview.querySelector("[data-route-wireguard]");
    const caption = preview.querySelector("[data-route-caption]");
    const idleTitle = title.textContent;
    const idleCaption = caption.textContent;
    const vpnSwitch = preview.querySelector("[data-route-switch]");
    const reducedMotion = window.matchMedia("(prefers-reduced-motion: reduce)");
    const supportsMotion = typeof graph.pauseAnimations === "function"
      && typeof graph.unpauseAnimations === "function";
    const routes = {
      off: {listed: "direct", regional: "direct", other: "direct"},
      smart: {listed: "vpn", regional: "direct", other: "direct"},
      all: {listed: "vpn", regional: "vpn", other: "vpn"},
      region: {listed: "vpn", regional: "direct", other: "vpn"},
    };
    const sources = Array.from(preview.querySelectorAll("[data-route-source]"), (element) => {
      const flow = graph.querySelector(`[data-route-flow="${element.dataset.routeSource}"]`);
      return {
        element,
        flow,
        paths: flow.querySelectorAll("path"),
        particles: flow.querySelectorAll("animateMotion"),
      };
    });
    const destinations = {
      vpn: preview.querySelector('[data-route-destination="vpn"]'),
      direct: preview.querySelector('[data-route-destination="direct"]'),
    };
    let happMode = "smart";
    let vpnEnabled = true;
    let activeRoute = routes.off;

    function updateMotion() {
      const playing = supportsMotion && !reducedMotion.matches;
      preview.toggleAttribute("data-route-playing", playing);
      if (supportsMotion) {
        if (playing) graph.unpauseAnimations();
        else graph.pauseAnimations();
      }
    }

    function drawRoutes() {
      const frame = viewport.getBoundingClientRect();
      const {width, height} = frame;
      if (!width || !height) return;
      const middle = (box) => box.top + box.height / 2 - frame.top;
      const targetBounds = {
        vpn: destinations.vpn.getBoundingClientRect(),
        direct: destinations.direct.getBoundingClientRect(),
      };
      graph.setAttribute("viewBox", `0 0 ${width} ${height}`);
      for (const {element, flow, paths, particles} of sources) {
        const destination = activeRoute[element.dataset.routeSource];
        const source = element.getBoundingClientRect();
        const target = targetBounds[destination];
        const startX = source.right - frame.left;
        const endX = target.left - frame.left;
        const startY = middle(source);
        const endY = middle(target);
        const distance = endX - startX;
        const curve = `M${startX} ${startY} C${startX + distance * .44} ${startY} ${startX + distance * .53} ${endY} ${endX} ${endY}`;
        element.dataset.routeTo = destination;
        flow.dataset.routeTo = destination;
        for (const path of paths) path.setAttribute("d", curve);
        for (const particle of particles) particle.setAttribute("path", curve);
      }
      const destinationKeys = Object.values(activeRoute);
      for (const [key, element] of Object.entries(destinations)) {
        element.toggleAttribute("data-route-active", destinationKeys.includes(key));
      }
    }

    function updateRoute() {
      const client = form?.querySelector('input[name="client_app"]:checked')?.value ?? preview.dataset.exampleClient;
      const happ = client === "happ";
      const wireguard = client === "wireguard";
      const selected = happ || wireguard;
      const connected = selected && vpnEnabled;
      const selectedMode = buttons.find((button) => button.dataset.routeMode === happMode);
      activeRoute = connected ? routes[wireguard ? "all" : happMode] : routes.off;
      vpnSwitch.hidden = !selected;
      vpnSwitch.setAttribute("aria-checked", String(connected));
      destinations.vpn.hidden = !selected;
      preview.dataset.routeMode = happ ? happMode : wireguard ? "wireguard" : "idle";
      if (modes) modes.hidden = !happ;
      wireguardHint.hidden = !wireguard;
      for (const button of buttons) {
        button.disabled = !connected;
        button.setAttribute("aria-pressed", String(button === selectedMode));
      }
      let description = idleCaption;
      if (selected) {
        title.textContent = wireguard ? preview.dataset.wireguardTitle : preview.dataset.happTitle;
        description = connected
          ? (wireguard ? preview.dataset.wireguardDescription : selectedMode.dataset.routeDescription)
          : preview.dataset.offDescription;
      } else {
        title.textContent = idleTitle;
      }
      if (caption.textContent !== description) caption.textContent = description;
      drawRoutes();
      updateMotion();
    }

    for (const button of buttons) {
      button.addEventListener("click", () => {
        if (happMode === button.dataset.routeMode) return;
        happMode = button.dataset.routeMode;
        updateRoute();
      });
    }
    vpnSwitch.addEventListener("click", () => {
      vpnEnabled = !vpnEnabled;
      updateRoute();
    });
    form?.addEventListener("change", (event) => {
      if (event.target.name === "client_app") {
        vpnEnabled = true;
        updateRoute();
      }
    });
    form?.addEventListener("reset", () => window.requestAnimationFrame(() => {
      vpnEnabled = true;
      happMode = "smart";
      updateRoute();
    }));
    window.addEventListener("pageshow", updateRoute);
    reducedMotion.addEventListener("change", updateMotion);
    if (window.ResizeObserver) new ResizeObserver(drawRoutes).observe(viewport);
    else window.addEventListener("resize", drawRoutes);

    preview.hidden = false;
    updateRoute();
  }
}
