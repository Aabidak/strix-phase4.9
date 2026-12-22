/* STRIX Enterprise & Visual Brain — Externalized Zero-FOUC Theme Bootstrap (CSP script-src 'self' compliant) */
(function () {
  "use strict";
  try {
    var root = document.documentElement;
    var raw = null;
    try { raw = localStorage.getItem("strix_enterprise_ui_prefs_v1"); } catch (_) {}
    var p = raw ? JSON.parse(raw) : {};
    var qs = new URLSearchParams(window.location.search || "");
    var theme = qs.get("theme") || p.theme || "black-diamond";
    root.setAttribute("data-strix-theme", theme);
    root.setAttribute("data-color-scheme", theme === "daylight-clarity" ? "light" : "dark");
    root.setAttribute("data-density", p.density === "compact" ? "compact" : "comfortable");
    root.setAttribute("data-reduced-motion", p.reducedMotion ? "true" : "false");
    root.setAttribute("data-presentation", p.presentationMode ? "true" : "false");
    if (qs.get("embed") === "1") {
      root.classList.add("vb-embedded");
      root.classList.add("strix-embedded");
    }
  } catch (_) {}
})();
