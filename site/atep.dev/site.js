// Theme toggle. Light is the default; a stored choice (theme-boot.js applies it before paint) wins.
(function () {
  var btn = document.getElementById("theme");
  if (!btn) return;
  var root = document.documentElement;
  function current() { return root.getAttribute("data-theme") === "dark" ? "dark" : "light"; }
  function label() {
    var light = current() === "light";
    btn.textContent = light ? "Use dark theme" : "Use light theme";
    btn.setAttribute("aria-pressed", light ? "true" : "false");
  }
  label();
  btn.addEventListener("click", function () {
    var next = current() === "light" ? "dark" : "light";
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

// In Practice: the scenarios stay hidden behind a "Show Scenarios" button. Without script they all show.
(function () {
  var h = document.getElementById("scenarios"), body = document.getElementById("scenarios-body");
  if (!h || !body) return;
  var btn = document.createElement("button");
  btn.type = "button";
  btn.className = "scen-btn";
  btn.setAttribute("aria-controls", "scenarios-body");
  function set(open) {
    body.hidden = !open;
    btn.setAttribute("aria-expanded", String(open));
    btn.textContent = open ? "Hide Scenarios" : "Show Scenarios";
  }
  h.textContent = "";
  h.appendChild(btn);
  btn.addEventListener("click", function () { set(body.hidden); });
  set(location.hash === "#scenarios");
})();

// Home page: the envelope in the hero diagram opens the extended info and scrolls to the envelope picture.
(function () {
  var more = document.getElementById("more"), btn = document.getElementById("more-btn"), fig = document.getElementById("envelope");
  if (!more || !btn || !fig) return;
  function go() {
    if (more.hidden) btn.click();
    fig.scrollIntoView({ block: "start", behavior: matchMedia("(prefers-reduced-motion: reduce)").matches ? "auto" : "smooth" });
  }
  document.querySelectorAll("a.hd-link").forEach(function (a) {
    a.addEventListener("click", function (e) { e.preventDefault(); go(); });
  });
  if (location.hash === "#envelope") go();
})();

// Tables: on a narrow screen each row becomes a small card, with the column name above each value. Without
// JavaScript the table scrolls sideways instead.
(function () {
  document.querySelectorAll(".tablewrap table").forEach(function (t) {
    var heads = t.querySelectorAll("thead th");
    if (!heads.length) return;
    var names = Array.prototype.map.call(heads, function (h) { return h.textContent.trim(); });
    t.querySelectorAll("tbody tr").forEach(function (tr) {
      Array.prototype.forEach.call(tr.children, function (cell, i) {
        if (i > 0 && names[i]) cell.setAttribute("data-label", names[i]);
      });
    });
    t.classList.add("stackable");
  });
})();
