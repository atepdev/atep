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

// Scenarios: search box and tag filter. Every word typed must appear in the title, text or tags. ?q= and ?tag=
// make a search linkable. Without script all scenarios show.
(function () {
  var finder = document.getElementById("finder"), q = document.getElementById("scen-q");
  if (!finder || !q) return;
  var chips = document.getElementById("scen-chips"), count = document.getElementById("scen-count");
  var cards = Array.prototype.map.call(document.querySelectorAll(".card.scenario"), function (el) {
    var tags = Array.prototype.map.call(el.querySelectorAll(".tags li"), function (li) { return li.textContent; });
    var text = Array.prototype.map.call(el.querySelectorAll("h3, p:not(.spec), .tags li"), function (n) { return n.textContent; }).join(" ").toLowerCase();
    return { el: el, tags: tags, text: text };
  });
  var all = [];
  cards.forEach(function (c) { c.tags.forEach(function (t) { if (all.indexOf(t) < 0) all.push(t); }); });
  all.sort(function (a, b) { return a.toLowerCase() < b.toLowerCase() ? -1 : 1; });
  var tag = "";
  function button(label, value, parent) {
    var b = document.createElement("button");
    b.type = "button";
    b.className = "chip";
    b.textContent = label;
    b.setAttribute("data-tag", value);
    b.addEventListener("click", function () {
      tag = tag === value ? "" : value;
      apply();
      if (parent !== chips) finder.scrollIntoView({ block: "start" });
    });
    parent.appendChild(b);
  }
  all.forEach(function (t) { button(t, t, chips); });
  cards.forEach(function (c) {
    c.el.querySelectorAll(".tags li").forEach(function (li) {
      var t = li.textContent;
      li.textContent = "";
      button(t, t, li);
    });
  });
  function apply() {
    var words = q.value.toLowerCase().split(/\s+/).filter(Boolean), shown = 0;
    cards.forEach(function (c) {
      var ok = (!tag || c.tags.indexOf(tag) >= 0) && words.every(function (w) { return c.text.indexOf(w) >= 0; });
      c.el.hidden = !ok;
      if (ok) shown++;
    });
    document.querySelectorAll(".chip").forEach(function (b) { b.setAttribute("aria-pressed", String(b.getAttribute("data-tag") === tag)); });
    count.textContent = shown ? "Showing " + shown + " of " + cards.length : "No scenario matches. Clear the search or the tag.";
    var p = new URLSearchParams();
    if (q.value) p.set("q", q.value);
    if (tag) p.set("tag", tag);
    var qs = p.toString();
    history.replaceState(null, "", location.pathname + (qs ? "?" + qs : "") + location.hash);
  }
  var start = new URLSearchParams(location.search);
  q.value = start.get("q") || "";
  if (all.indexOf(start.get("tag")) >= 0) tag = start.get("tag");
  q.addEventListener("input", apply);
  finder.hidden = false;
  apply();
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

// Specification: mark the section being read in the contents list; on a narrow screen the list starts closed.
(function () {
  var toc = document.getElementById("toc");
  if (!toc) return;
  var narrow = matchMedia("(max-width: 62rem)");
  if (narrow.matches) toc.open = false;
  var links = Array.prototype.slice.call(toc.querySelectorAll("a"));
  var heads = links.map(function (a) { return document.getElementById(a.getAttribute("href").slice(1)); });
  toc.addEventListener("click", function (e) { if (e.target.closest("a") && narrow.matches) toc.open = false; });
  function mark() {
    var at = -1;
    heads.forEach(function (h, i) { if (h.getBoundingClientRect().top < innerHeight * 0.3) at = i; });
    links.forEach(function (a, i) {
      if (i === at) a.setAttribute("aria-current", "true");
      else a.removeAttribute("aria-current");
    });
  }
  addEventListener("scroll", mark, { passive: true });
  mark();
})();

// Suite selector (home page), and a notice on pages that describe ATEP-1 only.
(function () {
  var root = document.documentElement, box = document.getElementById("suites");
  var buttons = box ? box.querySelectorAll("[data-pick]") : [];
  function current() { return root.getAttribute("data-suite") || "1"; }
  function choose(n) {
    if (n === "1") root.removeAttribute("data-suite");
    else root.setAttribute("data-suite", n);
    try { localStorage.setItem("suite", n); } catch (e) {}
    if (/[?&]suite=/i.test(location.search)) history.replaceState(null, "", location.pathname + location.hash);
    mark();
  }
  function mark() {
    Array.prototype.forEach.call(buttons, function (b) { b.setAttribute("aria-pressed", String(b.getAttribute("data-pick") === current())); });
  }
  Array.prototype.forEach.call(buttons, function (b) { b.addEventListener("click", function () { choose(b.getAttribute("data-pick")); }); });
  if (box) { box.hidden = false; mark(); }
  var main = document.querySelector("main[data-suite-note]");
  if (!main || current() === "1") return;
  var note = document.createElement("div");
  note.className = "note";
  var p = document.createElement("p");
  p.textContent = "You chose ATEP-" + current() + ", which is pending alpha release. This page describes ATEP-1. ";
  var back = document.createElement("button");
  back.type = "button";
  back.className = "chip";
  back.textContent = "Switch to ATEP-1";
  back.addEventListener("click", function () { choose("1"); note.remove(); });
  p.appendChild(back);
  note.appendChild(p);
  main.insertBefore(note, main.firstChild);
})();

// Narrow screens: the navigation folds behind a "Menu" button. Without script the links always show.
(function () {
  var header = document.querySelector("header.site"), nav = header && header.querySelector("nav"), theme = document.getElementById("theme");
  if (!nav || !theme) return;
  nav.id = "site-nav";
  var btn = document.createElement("button");
  btn.type = "button";
  btn.className = "menu-btn";
  btn.textContent = "Menu";
  btn.setAttribute("aria-controls", "site-nav");
  function set(open) {
    nav.classList.toggle("open", open);
    btn.setAttribute("aria-expanded", String(open));
    header.classList.toggle("menu-open", open);
  }
  set(false);
  header.insertBefore(btn, theme);
  btn.addEventListener("click", function () { set(!nav.classList.contains("open")); });
  nav.addEventListener("click", function (e) { if (e.target.closest("a")) set(false); });
  document.addEventListener("keydown", function (e) {
    if (e.key === "Escape" && nav.classList.contains("open")) { set(false); btn.focus(); }
  });
})();
