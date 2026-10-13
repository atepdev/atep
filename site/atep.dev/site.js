// Theme toggle. Dark is the default; a stored choice (theme-boot.js applies it before paint) wins.
(function () {
  var btn = document.getElementById("theme");
  if (!btn) return;
  var root = document.documentElement;
  function current() { return root.getAttribute("data-theme") === "light" ? "light" : "dark"; }
  function label() {
    var light = current() === "light";
    btn.textContent = light ? "Use dark theme" : "Use light theme";
    btn.setAttribute("aria-pressed", light ? "true" : "false");
  }
  label();
  btn.addEventListener("click", function () {
    var next = current() === "dark" ? "light" : "dark";
    root.setAttribute("data-theme", next);
    try { localStorage.setItem("theme", next); } catch (e) {}
    label();
  });
})();

// Home page: the sections under the hero stay hidden until the arrow in the hero is pressed. Without script they all show.
(function () {
  var btn = document.getElementById("more-btn"), more = document.getElementById("more");
  if (!btn || !more) return;
  more.hidden = true;
  btn.hidden = false;
  btn.addEventListener("click", function () {
    var open = more.hidden;
    more.hidden = !open;
    btn.setAttribute("aria-expanded", String(open));
    btn.setAttribute("aria-label", open ? "Hide the rest of the page" : "More about ATEP");
    if (open) more.scrollIntoView({ block: "start", behavior: matchMedia("(prefers-reduced-motion: reduce)").matches ? "auto" : "smooth" });
  });
})();
