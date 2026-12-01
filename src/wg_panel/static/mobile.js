"use strict";

{
  const menus = Array.from(document.querySelectorAll("[data-mobile-menu]"));
  const mobile = window.matchMedia("(max-width: 760px)");

  function closeMenus(restoreFocus = false) {
    for (const menu of menus) {
      if (!menu.open) continue;
      const focused = menu.contains(document.activeElement);
      menu.open = false;
      if (restoreFocus && focused) menu.querySelector("summary").focus();
    }
  }

  for (const menu of menus) {
    menu.addEventListener("toggle", () => {
      if (menu.open) for (const other of menus) if (other !== menu) other.open = false;
    });
  }

  document.addEventListener("click", (event) => {
    if (event.target.closest("[data-cabinet-tour]")) return;
    for (const menu of menus) {
      if (menu.open && !menu.contains(event.target)) menu.open = false;
    }
  });
  document.addEventListener("keydown", (event) => {
    if (event.key === "Escape" && menus.some((menu) => menu.open)) {
      event.preventDefault();
      closeMenus(true);
    }
  });

  function updateEditing() {
    const active = document.activeElement;
    const editable = active instanceof Element && active.matches(
      "textarea,select,input:not([type=checkbox]):not([type=radio]):not([type=button]):not([type=submit]):not([type=reset]):not([type=hidden]),[contenteditable=true]"
    );
    document.documentElement.classList.toggle("mobile-editing", mobile.matches && editable);
  }
  document.addEventListener("focusin", updateEditing);
  document.addEventListener("focusout", () => window.requestAnimationFrame(updateEditing));
  mobile.addEventListener("change", () => { closeMenus(); updateEditing(); });
  window.addEventListener("pageshow", () => {
    closeMenus();
    document.documentElement.classList.remove("menu-open");
    document.querySelector(".menu-toggle")?.setAttribute("aria-expanded", "false");
    updateEditing();
  });
}
