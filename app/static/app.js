/* OWNER: Kundi (Database, audit log & UI) */
/* HierVault — small UI helpers (theme persistence, mobile sidebar). No dependencies. */
(function () {
  var root = document.documentElement;

  function syncThemeLabel() {
    var btn = document.getElementById("theme-toggle");
    if (!btn) return;
    var dark = root.getAttribute("data-theme") !== "light";
    btn.setAttribute("aria-label", dark ? "Switch to light mode" : "Switch to dark mode");
    btn.setAttribute("title", dark ? "Switch to light mode" : "Switch to dark mode");
    var label = btn.querySelector(".theme-label");
    if (label) label.textContent = dark ? "Light mode" : "Dark mode";
    var sun = btn.querySelector(".icon-sun");
    var moon = btn.querySelector(".icon-moon");
    if (sun) sun.style.display = dark ? "" : "none";
    if (moon) moon.style.display = dark ? "none" : "";
  }

  var toggle = document.getElementById("theme-toggle");
  if (toggle) {
    toggle.addEventListener("click", function () {
      var next = root.getAttribute("data-theme") === "light" ? "dark" : "light";
      root.setAttribute("data-theme", next);
      try { localStorage.setItem("hv-theme", next); } catch (e) {}
      syncThemeLabel();
    });
  }
  syncThemeLabel();

  var menu = document.getElementById("menu-btn");
  var backdrop = document.getElementById("sidebar-backdrop");
  if (!menu) return; // The login page only has the theme switch.
  var sidebar = document.getElementById("sidebar");
  var mobile = window.matchMedia("(max-width: 900px)");
  function setNav(open) {
    document.body.classList.toggle("nav-open", open);
    menu.setAttribute("aria-expanded", String(open));
    // A translated drawer is still keyboard-accessible unless marked inert.
    sidebar.inert = mobile.matches && !open;
    menu.closest(".content").inert = open;
    if (open) sidebar.querySelector("a").focus();
    else if (mobile.matches) menu.focus({preventScroll: true});
  }
  sidebar.inert = mobile.matches;
  menu.addEventListener("click", function () { setNav(true); });
  sidebar.querySelector(".close-nav").addEventListener("click", function () { setNav(false); });
  backdrop.addEventListener("click", function () { setNav(false); });
  mobile.addEventListener("change", function () { setNav(false); });
  document.addEventListener("keydown", function (e) {
    if (e.key === "Escape" && document.body.classList.contains("nav-open")) setNav(false);
  });
})();
