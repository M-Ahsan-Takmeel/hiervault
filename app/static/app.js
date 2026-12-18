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
  function closeNav() { document.body.classList.remove("nav-open"); }
  if (menu) {
    menu.addEventListener("click", function () {
      document.body.classList.toggle("nav-open");
      menu.setAttribute("aria-expanded", document.body.classList.contains("nav-open") ? "true" : "false");
    });
  }
  if (backdrop) backdrop.addEventListener("click", closeNav);
  document.querySelectorAll(".side-nav a").forEach(function (a) {
    a.addEventListener("click", closeNav);
  });
  document.addEventListener("keydown", function (e) {
    if (e.key === "Escape") closeNav();
  });
})();
