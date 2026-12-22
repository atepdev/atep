// Runs in <head> before first paint: apply the stored theme choice. Without one, the theme is light.
try { var t = localStorage.getItem("theme"); document.documentElement.setAttribute("data-theme", t === "dark" ? "dark" : "light"); } catch (e) { document.documentElement.setAttribute("data-theme", "light"); }
