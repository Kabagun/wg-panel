"use strict";

{
  const preview = document.querySelector("[data-route-preview]");
  const form = preview?.closest("form");
  if (preview && form) {
    const graph = preview.querySelector("[data-route-lines]");
    const title = preview.querySelector("[data-route-title]");
    const modes = preview.querySelector("[data-route-modes]");
    const buttons = Array.from(modes.querySelectorAll("button[data-route-mode]"));
    const wireguardHint = preview.querySelector("[data-route-wireguard]");
    const caption = preview.querySelector("[data-route-caption]");
    const motion = preview.querySelector("[data-route-motion]");
    const playIcon = motion.querySelector("[data-route-play]");
    const pauseIcon = motion.querySelector("[data-route-pause]");
    const reducedMotion = window.matchMedia("(prefers-reduced-motion: reduce)");
    const supportsMotion = typeof graph.pauseAnimations === "function"
      && typeof graph.unpauseAnimations === "function";
    const routes = {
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
    let userPaused = false;
    let activeRoute = routes.smart;

    function updateMotion() {
      const unavailable = !supportsMotion || reducedMotion.matches;
      const playing = !unavailable && !userPaused;
      preview.toggleAttribute("data-route-playing", playing);
      motion.hidden = unavailable;
      const actionLabel = playing ? motion.dataset.pauseLabel : motion.dataset.playLabel;
      motion.setAttribute("aria-label", actionLabel);
      motion.title = actionLabel;
      playIcon.toggleAttribute("hidden", playing);
      pauseIcon.toggleAttribute("hidden", !playing);
      if (supportsMotion) {
        if (playing) graph.unpauseAnimations();
        else graph.pauseAnimations();
      }
    }

    function drawRoutes() {
      const frame = graph.getBoundingClientRect();
      const {width, height} = frame;
      if (!width || !height) return;
      const middle = (element) => {
        const box = element.getBoundingClientRect();
        return Math.round(box.top + box.height / 2 - frame.top);
      };
      graph.setAttribute("viewBox", `0 0 ${width} ${height}`);
      for (const {element, flow, paths, particles} of sources) {
        const destination = activeRoute[element.dataset.routeSource];
        const start = middle(element);
        const end = middle(destinations[destination]);
        const curve = `M0 ${start} C${width * .44} ${start} ${width * .53} ${end} ${width} ${end}`;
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
      const wireguard = form.querySelector('input[name="client_app"]:checked')?.value === "wireguard";
      const selectedMode = buttons.find((button) => button.dataset.routeMode === happMode);
      activeRoute = routes[wireguard ? "all" : happMode];
      preview.dataset.routeMode = wireguard ? "wireguard" : happMode;
      title.textContent = wireguard ? preview.dataset.wireguardTitle : preview.dataset.happTitle;
      modes.hidden = wireguard;
      wireguardHint.hidden = !wireguard;
      for (const button of buttons) {
        button.setAttribute("aria-pressed", String(button === selectedMode));
      }
      const description = wireguard ? preview.dataset.wireguardDescription : selectedMode.dataset.routeDescription;
      if (caption.textContent !== description) caption.textContent = description;
      drawRoutes();
      if (supportsMotion && typeof graph.setCurrentTime === "function") graph.setCurrentTime(0);
    }

    for (const button of buttons) {
      button.addEventListener("click", () => {
        if (happMode === button.dataset.routeMode) return;
        happMode = button.dataset.routeMode;
        updateRoute();
      });
    }
    motion.addEventListener("click", () => {
      userPaused = !userPaused;
      updateMotion();
    });
    form.addEventListener("change", (event) => {
      if (event.target.name === "client_app") updateRoute();
    });
    form.addEventListener("reset", () => window.requestAnimationFrame(updateRoute));
    window.addEventListener("pageshow", updateRoute);
    reducedMotion.addEventListener("change", updateMotion);
    if (window.ResizeObserver) new ResizeObserver(drawRoutes).observe(graph);
    else window.addEventListener("resize", drawRoutes);

    preview.hidden = false;
    updateRoute();
    updateMotion();
  }
}
