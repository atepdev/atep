// Runs in <head> before first paint: apply the stored theme choice. Without one, the theme is light.
try { var t = localStorage.getItem("theme"); document.documentElement.setAttribute("data-theme", t === "dark" ? "dark" : "light"); } catch (e) { document.documentElement.setAttribute("data-theme", "light"); }
// The chosen cryptographic suite (ATEP-1 when none): ?suite=ATEP-2 wins and is remembered. Without script, ATEP-1 shows.
try {
  var u = /[?&]suite=ATEP-([123])(?:&|#|$)/i.exec(location.search);
  if (u) localStorage.setItem("suite", u[1]);
  var n = (u && u[1]) || localStorage.getItem("suite");
  if (n === "2" || n === "3") document.documentElement.setAttribute("data-suite", n);
} catch (e) {}
// Marks that script runs, so a narrow screen can fold the navigation away before first paint (site.js adds the button).
document.documentElement.classList.add("js");
